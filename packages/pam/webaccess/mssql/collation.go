package mssql

import (
	"strings"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
)

// The code page tedious picked for a collation, from its sort id or else its language id.
var codepageByLanguageID = map[uint32]int{
	0x0401: 1256, 0x0404: 950, 0x0405: 1250, 0x0406: 1252, 0x0408: 1253, 0x0409: 1252, 0x040A: 1252, 0x040B: 1252,
	0x040C: 1252, 0x040D: 1255, 0x040E: 1250, 0x040F: 1252, 0x0411: 932, 0x0412: 949, 0x0414: 1252, 0x0415: 1250,
	0x0417: 1252, 0x0418: 1250, 0x0419: 1251, 0x041A: 1250, 0x041B: 1250, 0x041C: 1250, 0x041E: 874, 0x041F: 1254,
	0x0420: 1256, 0x0422: 1251, 0x0424: 1250, 0x0425: 1257, 0x0426: 1257, 0x0427: 1257, 0x0429: 1256, 0x042A: 1258,
	0x042C: 1254, 0x042E: 1252, 0x042F: 1251, 0x043B: 1252, 0x043F: 1251, 0x0442: 1250, 0x0443: 1254, 0x0444: 1251,
	0x0452: 1252, 0x0462: 1252, 0x046D: 1251, 0x047A: 1252, 0x047C: 1252, 0x047E: 1252, 0x0480: 1256, 0x0483: 1252,
	0x0485: 1251, 0x048C: 1256, 0x0804: 936, 0x081A: 1250, 0x082C: 1251, 0x083B: 1252, 0x085F: 1252, 0x0C04: 950,
	0x0C0A: 1252, 0x0C1A: 1251, 0x1404: 950, 0x141A: 1250, 0x201A: 1251, 0x0407: 1252, 0x0437: 1252,
}

var codepageBySortID = map[byte]int{
	30: 437, 31: 437, 32: 437, 33: 437, 34: 437,
	40: 850, 41: 850, 42: 850, 43: 850, 44: 850, 49: 850,
	51: 1252, 52: 1252, 53: 1252, 54: 1252,
	55: 850, 56: 850, 57: 850, 58: 850, 59: 850, 60: 850, 61: 850,
	80: 1250, 81: 1250, 82: 1250, 83: 1250, 84: 1250, 85: 1250, 86: 1250, 87: 1250, 88: 1250, 89: 1250, 90: 1250,
	91: 1250, 92: 1250, 93: 1250, 94: 1250, 95: 1250, 96: 1250,
	104: 1251, 105: 1251, 106: 1251, 107: 1251, 108: 1251,
	112: 1253, 113: 1253, 114: 1253, 120: 1253, 121: 1253, 122: 1253, 124: 1253,
	128: 1254, 129: 1254, 130: 1254,
	136: 1255, 137: 1255, 138: 1255,
	144: 1256, 145: 1256, 146: 1256,
	152: 1257, 153: 1257, 154: 1257, 155: 1257, 156: 1257, 157: 1257, 158: 1257, 159: 1257, 160: 1257,
	183: 1252, 184: 1252, 185: 1252, 186: 1252,
}

var encodingByCodepage = map[int]encoding.Encoding{
	437:  charmap.CodePage437,
	850:  charmap.CodePage850,
	874:  charmap.Windows874,
	932:  japanese.ShiftJIS,
	936:  simplifiedchinese.GBK,
	949:  korean.EUCKR,
	950:  traditionalchinese.Big5,
	1250: charmap.Windows1250,
	1251: charmap.Windows1251,
	1252: charmap.Windows1252,
	1253: charmap.Windows1253,
	1254: charmap.Windows1254,
	1255: charmap.Windows1255,
	1256: charmap.Windows1256,
	1257: charmap.Windows1257,
	1258: charmap.Windows1258,
}

// windowsChars are the characters Windows, and so tedious's iconv-lite, read differently in a double-byte code page
// from Go's decoder, which follows the WHATWG Encoding Standard.
type windowsChars struct {
	isLead func(c byte) bool
	char   func(lead, trail byte) (rune, bool)
}

var windowsCharsByCodepage = map[int]*windowsChars{
	// The user-defined area, where Japanese databases keep gaiji, is the Private Use Area
	932: {
		isLead: func(c byte) bool { return (0x81 <= c && c <= 0x9F) || (0xE0 <= c && c <= 0xFC) },
		char: func(lead, trail byte) (rune, bool) {
			if lead < 0xF0 || lead > 0xF9 || trail < 0x40 || trail == 0x7F || trail > 0xFC {
				return 0, false
			}
			offset := rune(trail) - 0x40
			if trail > 0x7F {
				offset--
			}
			return 0xE000 + rune(lead-0xF0)*188 + offset, true
		},
	},
	950: {
		isLead: func(c byte) bool { return 0x81 <= c && c <= 0xFE },
		char: func(lead, trail byte) (rune, bool) {
			return 0x2593, lead == 0xF9 && trail == 0xFE
		},
	},
}

const collationFlagUTF8 = 1 << 6

// collation is the decoder for a column's character data; nil means UTF-8, tedious's fallback.
type collation struct {
	enc     encoding.Encoding
	windows *windowsChars
}

func parseCollation(b []byte) collation {
	lcid := uint32(b[2]&0x0F)<<16 | uint32(b[1])<<8 | uint32(b[0])
	flags := (b[3]&0x0F)<<4 | (b[2]&0xF0)>>4
	sortID := b[4]
	if flags&collationFlagUTF8 != 0 {
		return collation{}
	}
	var codepage int
	if sortID != 0 {
		codepage = codepageBySortID[sortID]
	} else {
		codepage = codepageByLanguageID[lcid&0xFFFF]
	}
	return collation{enc: encodingByCodepage[codepage], windows: windowsCharsByCodepage[codepage]}
}

func (c collation) decode(b []byte) string {
	if c.enc == nil {
		return decodeUTF8(b)
	}
	if c.windows != nil {
		return c.decodeWithWindowsChars(b)
	}
	out, err := c.enc.NewDecoder().Bytes(b)
	if err != nil {
		return decodeUTF8(b)
	}
	return string(out)
}

// decodeWithWindowsChars decodes the bytes between Windows' characters with enc. It steps over characters as enc's
// decoder does, where a lead byte takes the next byte too unless that is below 0x40 or 0x7F, so each run starts on a
// character.
func (c collation) decodeWithWindowsChars(b []byte) string {
	var out strings.Builder
	run := 0
	flush := func(end int) bool {
		decoded, err := c.enc.NewDecoder().Bytes(b[run:end])
		if err != nil {
			return false
		}
		out.Write(decoded)
		return true
	}
	for i := 0; i < len(b); {
		if !c.windows.isLead(b[i]) || i+1 == len(b) || b[i+1] < 0x40 || b[i+1] == 0x7F {
			i++
			continue
		}
		if r, ok := c.windows.char(b[i], b[i+1]); ok {
			if !flush(i) {
				return decodeUTF8(b)
			}
			out.WriteRune(r)
			run = i + 2
		}
		i += 2
	}
	if !flush(len(b)) {
		return decodeUTF8(b)
	}
	return out.String()
}
