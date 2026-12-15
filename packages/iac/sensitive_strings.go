package iac

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	hclQuotedPattern       = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)
	hclHeredocStartPattern = regexp.MustCompile(`<<(-?)([A-Za-z_][A-Za-z0-9_-]*)\r?\n`)
	hclTemplateMarker      = regexp.MustCompile(`\$\$\{|%%\{`)
)

// sensitiveStringsOf returns every string worth masking for one sensitive variable: the value itself and, for an HCL
// value, the strings it is written with (quoted members and heredocs, raw and decoded), which the engine prints on
// their own. Interpolations are evaluated by the engine and cannot be predicted
// here. The backend masks plan and state summaries with the same rules, so a value hidden in one is hidden in both.
func sensitiveStringsOf(value string, isHcl bool) []string {
	candidates := []string{value}
	if isHcl {
		for _, match := range hclQuotedPattern.FindAllStringSubmatch(value, -1) {
			candidates = append(candidates, match[1])
			if decoded, ok := decodeHclQuoted(match[1]); ok {
				candidates = append(candidates, decoded)
			}
		}
		candidates = append(candidates, heredocsOf(value)...)
	}
	seen := map[string]bool{}
	var kept []string
	for _, candidate := range candidates {
		if len(candidate) >= minMaskedValueLength && !seen[candidate] {
			seen[candidate] = true
			kept = append(kept, candidate)
		}
	}
	return kept
}

func unescapeTemplateMarkers(text string) string {
	return hclTemplateMarker.ReplaceAllStringFunc(text, func(marker string) string { return marker[1:] })
}

func decodeHclQuoted(inner string) (string, bool) {
	var decoded strings.Builder
	for at := 0; at < len(inner); at++ {
		char := inner[at]
		switch {
		case char == '\\' && at+1 < len(inner):
			next := inner[at+1]
			switch next {
			case 'n':
				decoded.WriteByte('\n')
			case 'r':
				decoded.WriteByte('\r')
			case 't':
				decoded.WriteByte('\t')
			case '"', '\\':
				decoded.WriteByte(next)
			case 'u', 'U':
				width := 4
				if next == 'U' {
					width = 8
				}
				if at+2+width > len(inner) {
					return "", false
				}
				codePoint, err := strconv.ParseUint(inner[at+2:at+2+width], 16, 32)
				if err != nil || codePoint > utf8.MaxRune {
					return "", false
				}
				decoded.WriteRune(rune(codePoint))
				at += width
			default:
				return "", false
			}
			at++
		case char == '\\':
			return "", false
		case (char == '$' || char == '%') && strings.HasPrefix(inner[at+1:], string(char)+"{"):
			decoded.WriteByte(char)
			decoded.WriteByte('{')
			at += 2
		default:
			decoded.WriteByte(char)
		}
	}
	return decoded.String(), true
}

// heredocsOf decodes every heredoc in an HCL value: from `<<ID` or `<<-ID` to the first line holding only ID.
func heredocsOf(value string) []string {
	var found []string
	for _, start := range hclHeredocStartPattern.FindAllStringSubmatchIndex(value, -1) {
		indented := start[3] > start[2]
		marker := value[start[4]:start[5]]
		var lines []string
		closed := false
		for _, line := range strings.SplitAfter(value[start[1]:], "\n") {
			trimmed := strings.TrimRight(line, "\r\n")
			if strings.Trim(trimmed, " \t") == marker {
				closed = true
				break
			}
			lines = append(lines, trimmed)
		}
		if !closed {
			continue
		}
		if indented {
			strip := 0
			first := true
			for _, line := range lines {
				if strings.TrimSpace(line) == "" {
					continue
				}
				if width := len(line) - len(strings.TrimLeft(line, " \t")); first || width < strip {
					strip, first = width, false
				}
			}
			for index, line := range lines {
				if len(line) >= strip {
					lines[index] = line[strip:]
				} else {
					lines[index] = strings.TrimLeft(line, " \t")
				}
			}
		}
		// A heredoc's string ends in a newline, which the engine drops when it prints the value as a heredoc again.
		content := unescapeTemplateMarkers(strings.Join(lines, "\n"))
		found = append(found, content+"\n", content)
	}
	return found
}
