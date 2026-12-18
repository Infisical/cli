package mssql

import (
	"encoding/hex"
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// The values a column decodes to are the ones tedious produced, so they render exactly as they did on the platform:
// nil, bool, float64 (a JavaScript number), string, []byte, and jsDate.

// jsDate is a JavaScript Date (whole milliseconds since the epoch, UTC) plus the sub-millisecond part tedious keeps
// beside it, in 100 ns ticks.
type jsDate struct {
	ms    int64
	ticks int64
}

func (d jsDate) utc() time.Time {
	return time.UnixMilli(d.ms).UTC()
}

const (
	msPerDay     = 86400000
	utcEpoch1900 = -2208988800000
	utcEpoch2000 = 946684800000
)

// resolveTypeName tells smalldatetime from datetime, which tedious both names DateTimeN; only the 4-byte length differs.
func resolveTypeName(typeName string, dataLength int) string {
	if typeName == "DateTimeN" && dataLength == 4 {
		return "SmallDateTime"
	}
	return typeName
}

// decimalScale returns -1 for a type that is not decimal or money.
func decimalScale(typeName string, scale int) int {
	switch typeName {
	case "Money", "MoneyN", "SmallMoney":
		return 4
	case "Decimal", "Numeric", "DecimalN", "NumericN":
		return max(scale, 0)
	}
	return -1
}

// isLossyDecimal reports a decimal or money value whose stored integer passed 2^52, where dividing it by 10^scale into
// a double (as tedious did) can round the last digit.
func isLossyDecimal(value any, typeName string, scale int) bool {
	digits := decimalScale(typeName, scale)
	number, ok := value.(float64)
	return digits >= 0 && digits < len(powersOfTen) && ok && float64(math.Abs(number)*powersOfTen[digits]) > float64(1<<52)
}

// formatValue renders decimals, money, dates, binary and bits in SQL Server's literal format, losslessly where tedious
// allowed it, because the grid sends these values back as row keys. A scale of -1 is one tedious left undefined.
func formatValue(value any, typeName string, scale int) any {
	switch v := value.(type) {
	case nil:
		return nil
	case bool:
		if v {
			return "true"
		}
		return "false"
	case float64:
		if digits := decimalScale(typeName, scale); digits >= 0 {
			return jsToFixed(v, digits)
		}
		return jsNumber(v)
	case []byte:
		return "0x" + strings.ToUpper(hex.EncodeToString(v))
	case jsDate:
		if scale < 0 {
			scale = 7
		}
		switch typeName {
		case "Date":
			return formatDate(v)
		case "Time":
			return formatTime(v, scale)
		case "DateTime2":
			return formatDate(v) + " " + formatTime(v, scale)
		case "DateTimeOffset":
			return formatDate(v) + " " + formatTime(v, scale) + " +00:00"
		case "SmallDateTime":
			return formatDate(v) + " " + formatTime(v, 0)
		default:
			return formatDate(v) + " " + formatTime(v, 3)
		}
	}
	return value
}

func pad(n, width int) string {
	s := strconv.Itoa(n)
	for len(s) < width {
		s = "0" + s
	}
	return s
}

func formatDate(d jsDate) string {
	t := d.utc()
	return pad(t.Year(), 4) + "-" + pad(int(t.Month()), 2) + "-" + pad(t.Day(), 2)
}

func formatFraction(d jsDate, scale int) string {
	if scale <= 0 {
		return ""
	}
	ticks := int64(d.utc().Nanosecond()/1e6)*10000 + d.ticks
	digits := pad(int(ticks), 7)
	if scale < len(digits) {
		digits = digits[:scale]
	}
	return "." + digits
}

func formatTime(d jsDate, scale int) string {
	t := d.utc()
	return pad(t.Hour(), 2) + ":" + pad(t.Minute(), 2) + ":" + pad(t.Second(), 2) + formatFraction(d, scale)
}

// jsNumber keeps a number a number, folding -0 to 0 as JSON.stringify does.
func jsNumber(v float64) float64 {
	if v == 0 {
		return 0
	}
	return v
}

// jsNumberString is Number.prototype.toString for a finite number.
func jsNumberString(v float64) string {
	if v == 0 {
		return "0"
	}
	abs := math.Abs(v)
	if abs >= 1e21 || abs < 1e-6 {
		s := strconv.FormatFloat(v, 'e', -1, 64)
		mantissa, exponent, _ := strings.Cut(s, "e")
		sign := exponent[0]
		exponent = strings.TrimLeft(exponent[1:], "0")
		return mantissa + "e" + string(sign) + exponent
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

// jsToFixed is Number.prototype.toFixed: the exact value of the double, rounded half away from zero.
func jsToFixed(v float64, digits int) string {
	if math.Abs(v) >= 1e21 {
		return jsNumberString(v)
	}
	negative := v < 0
	exact := new(big.Rat).SetFloat64(math.Abs(v))
	exact.Mul(exact, new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(digits)), nil)))
	exact.Add(exact, big.NewRat(1, 2))
	n := new(big.Int).Quo(exact.Num(), exact.Denom())
	s := n.String()
	if digits > 0 {
		for len(s) <= digits {
			s = "0" + s
		}
		s = s[:len(s)-digits] + "." + s[len(s)-digits:]
	}
	if negative {
		s = "-" + s
	}
	return s
}

// jsLength is a string's length as JavaScript counts it, in UTF-16 code units.
func jsLength(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	return n
}

// jsSlice cuts a string to at most n UTF-16 code units, as String.prototype.slice(0, n) does. A surrogate pair split
// in half is dropped rather than kept as a lone surrogate, which Go strings cannot hold.
func jsSlice(s string, n int) string {
	units := 0
	for i, r := range s {
		width := 1
		if r >= 0x10000 {
			width = 2
		}
		if units+width > n {
			return s[:i]
		}
		units += width
	}
	return s
}

// decodeUCS2 decodes UTF-16LE as Buffer.toString("ucs2") does, except that a lone surrogate becomes U+FFFD.
func decodeUCS2(b []byte) string {
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(units))
}

// guidString renders a uniqueidentifier as tedious did: upper case, with the first three groups byte-swapped.
func guidString(b []byte) string {
	order := []int{3, 2, 1, 0, -1, 5, 4, -1, 7, 6, -1, 8, 9, -1, 10, 11, 12, 13, 14, 15}
	var sb strings.Builder
	const digits = "0123456789ABCDEF"
	for _, i := range order {
		if i < 0 {
			sb.WriteByte('-')
			continue
		}
		sb.WriteByte(digits[b[i]>>4])
		sb.WriteByte(digits[b[i]&0x0F])
	}
	return sb.String()
}

// decodeUTF8 replaces each invalid byte with U+FFFD.
func decodeUTF8(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var sb strings.Builder
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		sb.WriteRune(r)
		b = b[size:]
	}
	return sb.String()
}
