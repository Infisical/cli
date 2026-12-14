package diagnostics

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

const redacted = "[REDACTED]"

// Go's regexp package is RE2.
var scrubRules = []struct {
	pattern     *regexp.Regexp
	replacement string
}{
	{regexp.MustCompile(`-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----`), redacted},
	{regexp.MustCompile(`-----BEGIN [A-Z0-9 ]+-----[\s\S]*`), redacted},
	{regexp.MustCompile(`gwe_[A-Za-z0-9_\-]+`), redacted},
	{regexp.MustCompile(`eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*`), redacted},
	{regexp.MustCompile(`st\.[A-Za-z0-9]+\.[A-Za-z0-9]+\.[A-Za-z0-9]+`), redacted},
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]{8,}`), "${1} " + redacted},
	{regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://)[^/\s:@"]+:[^/\s@"]+@`), "${1}" + redacted + "@"},
	{regexp.MustCompile(`(?i)(\bpassword\s+)'(?:[^']|'')*'`), "${1}'" + redacted + "'"},
	{regexp.MustCompile(`(?i)\b([A-Za-z_\-]*(?:secret|password|passwd|passphrase|pwd|token|api[_-]?key|access[_-]?key|private[_-]?key|pin|jwt|credentials?|cookie))(\\?"?\s*[:=]\s*\\?"?)[^\s"\\&,;]+`), "${1}${2}" + redacted},
}

func Scrub(text string) string {
	for _, rule := range scrubRules {
		text = rule.pattern.ReplaceAllString(text, rule.replacement)
	}
	return text
}

// Fields that carry what a user ran against a target (SQL, shell commands), which can hold passwords in any form.
var targetDataLogFields = map[string]bool{
	"query": true, "command": true, "cmd": true, "statement": true, "sql": true, "args": true, "params": true,
	"body": true, "payload": true, "notice": true, "detail": true, "hint": true,
}

var sessionLogFields = []string{"sessionID", "sessionId", "session_id"}

var secretKeySuffixes = []string{
	"secret", "password", "passwd", "passphrase", "pwd", "token", "apikey", "api_key", "accesskey", "access_key",
	"privatekey", "private_key", "pin", "jwt", "credential", "credentials", "cookie", "authorization",
}

func isSecretKey(key string) bool {
	lower := strings.ToLower(key)
	for _, suffix := range secretKeySuffixes {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

var urlLogFields = map[string]bool{"url": true, "uri": true, "requesturl": true, "request_url": true}

// Query strings can carry API keys and signed-URL signatures under any name.
func stripQuery(raw string) string {
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		return raw[:i] + "?" + redacted
	}
	return raw
}

func scrubValue(key string, value any) any {
	if targetDataLogFields[strings.ToLower(key)] || isSecretKey(key) {
		return redacted
	}
	switch v := value.(type) {
	case string:
		if urlLogFields[strings.ToLower(key)] {
			v = stripQuery(v)
		}
		return Scrub(v)
	case map[string]any:
		for k, inner := range v {
			v[k] = scrubValue(k, inner)
		}
		return v
	case []any:
		for i, inner := range v {
			v[i] = scrubValue(key, inner)
		}
		return v
	}
	return value
}

// ScrubLogLine returns false for a line that is not a JSON object, so the caller drops it rather than guessing.
func ScrubLogLine(line []byte) ([]byte, bool) {
	var event map[string]any
	if err := json.Unmarshal(line, &event); err != nil {
		return nil, false
	}
	for k, v := range event {
		event[k] = scrubValue(k, v)
	}
	// Inside a session, an error can quote the target's data, such as a value a database refused.
	for _, field := range sessionLogFields {
		if _, ok := event[field]; ok {
			if _, hasErr := event["error"]; hasErr {
				event["error"] = redacted
			}
			break
		}
	}
	out, err := json.Marshal(event)
	if err != nil {
		return nil, false
	}
	return out, true
}

var (
	secretNameWords = []string{"TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASSPHRASE", "CREDENTIAL", "PRIVATE", "COOKIE", "JWT"}
	// An encoded value (such as INFISICAL_AGENT_CONFIG_BASE64) hides whatever it holds from Scrub.
	secretNameParts = map[string]bool{"KEY": true, "PIN": true, "PASS": true, "PWD": true, "HEADERS": true, "BASE64": true}
)

var proxyEnvNames = map[string]bool{
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "NO_PROXY": true, "ALL_PROXY": true,
	"http_proxy": true, "https_proxy": true, "no_proxy": true, "all_proxy": true,
}

func isSecretName(name string) bool {
	upper := strings.ToUpper(name)
	for _, word := range secretNameWords {
		if strings.Contains(upper, word) {
			return true
		}
	}
	for _, part := range strings.Split(upper, "_") {
		if secretNameParts[part] {
			return true
		}
	}
	return false
}

func isIncludedEnvName(name string) bool {
	return proxyEnvNames[name] ||
		strings.HasPrefix(name, "INFISICAL_") ||
		strings.HasPrefix(name, "LOG_") ||
		name == "NO_COLOR" ||
		name == "KUBERNETES_SERVICE_HOST"
}

func RedactEnv(environ []string) map[string]string {
	out := map[string]string{}
	for _, entry := range environ {
		name, value, found := strings.Cut(entry, "=")
		if !found || !isIncludedEnvName(name) {
			continue
		}
		switch {
		case isSecretName(name):
			out[name] = redacted
		case proxyEnvNames[name]:
			out[name] = RedactProxyURL(value)
		default:
			out[name] = Scrub(value)
		}
	}
	return out
}

func RedactProxyURL(value string) string {
	if value == "" {
		return value
	}
	candidate := value
	if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}
	parsed, err := url.Parse(candidate)
	if err != nil || parsed.Host == "" {
		if strings.Contains(value, "@") {
			return redacted
		}
		return Scrub(value)
	}
	if parsed.User == nil {
		return value
	}
	parsed.User = url.User("REDACTED")
	if candidate != value {
		return strings.TrimPrefix(parsed.String(), "http://")
	}
	return parsed.String()
}
