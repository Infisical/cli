package masking

import (
	_ "embed"
	"strings"
	"unicode"
	"unicode/utf8"
)

// message_words.txt holds the words of the messages Postgres, MongoDB and Snowflake send, such as "invalid", "syntax"
// and type names, so a masked message still says what went wrong. It has no numbers and no single letters but "a",
// since a message quotes those from the data more than any other words.
//
//go:embed message_words.txt
var messageWordList string

var messageWords = NewKnownWords(messageWordList)

// KnownWords are words a server message can show besides its own, such as those of the statement it answers, which an
// error quotes back when it names a mistyped table. Words match ignoring case.
type KnownWords map[string]struct{}

func NewKnownWords(texts ...string) KnownWords {
	known := KnownWords{}
	for _, text := range texts {
		known.Add(text)
	}
	return known
}

func (k KnownWords) Add(text string) {
	forEachWord(text, func(start, end int) {
		k[strings.ToLower(text[start:end])] = struct{}{}
	})
}

// AddUpTo adds the words in at most budget bytes of text and takes what it read from budget, so reading a large
// request for its words stops at a limit even inside one value.
func (k KnownWords) AddUpTo(text string, budget *int) {
	if *budget <= 0 {
		return
	}
	text = text[:min(len(text), *budget)]
	*budget -= len(text)
	k.Add(text)
}

// MaskMessage hides each word of a server message that is neither a word of the server's own messages nor known,
// merging hidden words and what separates them into one placeholder unless a quote or bracket does, so a value's
// shape stays hidden but a hidden name before it doesn't swallow the quotes around it. A message can quote a value the
// statement read, such as the input to a failed cast, and this keeps what the message says without the value.
func MaskMessage(message string, known ...KnownWords) string {
	var out strings.Builder
	written, hideStart, hideEnd := 0, -1, -1
	flush := func() {
		if hideStart < 0 {
			return
		}
		out.WriteString(message[written:hideStart])
		out.WriteString(Placeholder)
		written, hideStart = hideEnd, -1
	}
	forEachWord(message, func(start, end int) {
		if shows(message[start:end], known) {
			flush()
			return
		}
		if hideStart >= 0 && strings.ContainsAny(message[hideEnd:start], "\"'`(){}[]") {
			flush()
		}
		if hideStart < 0 {
			hideStart = start
		}
		hideEnd = end
	})
	flush()
	if written == 0 {
		return message
	}
	out.WriteString(message[written:])
	return out.String()
}

func shows(word string, known []KnownWords) bool {
	word = strings.ToLower(word)
	if isKnown(word, known) {
		return true
	}
	// A possessive, as in "$arrayElemAt's first argument", names its stem.
	for _, suffix := range []string{"'s", "’s"} {
		if stem, ok := strings.CutSuffix(word, suffix); ok {
			return isKnown(stem, known)
		}
	}
	return false
}

func isKnown(word string, known []KnownWords) bool {
	if _, ok := messageWords[word]; ok {
		return true
	}
	for _, words := range known {
		if _, ok := words[word]; ok {
			return true
		}
	}
	return false
}

// forEachWord calls fn with the bounds of each word in text: a run of letters, digits, marks and underscores, which an
// apostrophe between two letters continues, as in "can't".
func forEachWord(text string, fn func(start, end int)) {
	start := -1
	for i, r := range text {
		inWord := r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r)
		if !inWord && start >= 0 && (r == '\'' || r == '’') {
			previous, _ := utf8.DecodeLastRuneInString(text[:i])
			next, _ := utf8.DecodeRuneInString(text[i+utf8.RuneLen(r):])
			inWord = unicode.IsLetter(previous) && unicode.IsLetter(next)
		}
		switch {
		case inWord && start < 0:
			start = i
		case !inWord && start >= 0:
			fn(start, i)
			start = -1
		}
	}
	if start >= 0 {
		fn(start, len(text))
	}
}
