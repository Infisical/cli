package iac

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	// HCL ends a quoted string at its line, so a quote left open (one inside a heredoc) never swallows a later member.
	hclQuotedPattern     = regexp.MustCompile(`"((?:[^"\\\n]|\\[^\n])*)"`)
	hclHeredocIdentifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)
	hclTemplateMarker    = regexp.MustCompile(`\$\$\{|%%\{`)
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

// heredocsOf decodes every heredoc in an HCL value: from a line ending in `<<ID` or `<<-ID` to the next line holding
// only ID. Each closing line is found through an index of the lines, never by scanning ahead, so a value full of
// heredocs that never close stays linear.
func heredocsOf(value string) []string {
	lines := strings.Split(value, "\n")
	linesByText := map[string][]int{}
	for index, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		lines[index] = line
		text := strings.Trim(line, " \t")
		linesByText[text] = append(linesByText[text], index)
	}
	nextLineHolding := func(text string, after int) int {
		indexes := linesByText[text]
		at := sort.SearchInts(indexes, after+1)
		if at == len(indexes) {
			return -1
		}
		return indexes[at]
	}

	var found []string
	for index := 0; index < len(lines); index++ {
		line := lines[index]
		opener := strings.LastIndex(line, "<<")
		if opener == -1 {
			continue
		}
		identifier := line[opener+2:]
		indented := strings.HasPrefix(identifier, "-")
		identifier = strings.TrimPrefix(identifier, "-")
		if !hclHeredocIdentifier.MatchString(identifier) {
			continue
		}
		closer := nextLineHolding(identifier, index)
		if closer == -1 {
			continue
		}
		body := append([]string{}, lines[index+1:closer]...)
		if indented {
			strip := -1
			for _, bodyLine := range body {
				if width := leadingSpaces(bodyLine); width < utf8.RuneCountInString(bodyLine) && (strip == -1 || width < strip) {
					strip = width
				}
			}
			for at, bodyLine := range body {
				body[at] = dropRunes(bodyLine, min(max(strip, 0), leadingSpaces(bodyLine)))
			}
		}
		// A heredoc's string ends in a newline, which the engine drops when it prints the value as a heredoc again.
		content := unescapeTemplateMarkers(strings.Join(body, "\n"))
		found = append(found, content+"\n", content)
		index = closer
	}
	return found
}

// leadingSpaces counts the characters HCL strips from the start of a `<<-` heredoc's line: unicode.IsSpace, one per
// character rather than per byte.
func leadingSpaces(line string) int {
	count := 0
	for _, char := range line {
		if !unicode.IsSpace(char) {
			break
		}
		count++
	}
	return count
}

func dropRunes(line string, count int) string {
	for at := range line {
		if count == 0 {
			return line[at:]
		}
		count--
	}
	return ""
}
