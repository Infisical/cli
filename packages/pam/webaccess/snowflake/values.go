package snowflake

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The platform read results through the Node driver with fetchAsString ["Boolean", "Number"] and no statement
// parameters, since the gateway's proxy sends none with a result. The conversions below reproduce what that
// produced for each type, so the web app receives the same values.

type column struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Scale *int   `json:"scale"`
}

// The driver's null for a column it renders as a string is the text NULL
const nullAsString = "NULL"

// Byte accounting counted a DATE as the driver serialized it ("YYYY-MM-DDT00:00:00Z") before the platform cut it
// to the date, which is ten characters longer.
const dateAccountingExtra = 10

type valueConverter struct {
	// Where TIMESTAMP_LTZ values are shown, from the session's TIMEZONE parameter
	ltzLocation *time.Location
}

// convert returns the browser value for one cell and the extra bytes the platform counted for it.
func (vc valueConverter) convert(col column, raw any) (any, int) {
	kind := col.Type
	if raw == nil {
		switch kind {
		case "fixed", "real", "boolean", "time":
			return nullAsString, 0
		}
		return nil, 0
	}
	text, isText := raw.(string)
	if !isText {
		return raw, 0
	}

	switch kind {
	case "fixed", "real":
		return text, 0
	case "boolean":
		switch strings.ToUpper(text) {
		case "1", "TRUE":
			return "TRUE", 0
		case "0", "FALSE":
			return "FALSE", 0
		}
		return text, 0
	case "date":
		return formatDate(text), dateAccountingExtra
	case "time", "timestamp_ntz":
		instant, ok := parseEpoch(text)
		if !ok {
			return text, 0
		}
		return formatMomentDefault(instant.In(time.UTC)), 0
	case "timestamp_ltz":
		instant, ok := parseEpoch(text)
		if !ok {
			return text, 0
		}
		location := vc.ltzLocation
		if location == nil {
			location = time.UTC
		}
		return formatMomentDefault(instant.In(location)), 0
	case "timestamp_tz":
		return formatTimestampTz(text), 0
	case "binary":
		decoded, err := hex.DecodeString(text)
		if err != nil {
			return text, 0
		}
		return bufferJSON(decoded), 0
	case "variant", "object", "array", "map":
		if text == "" {
			return nil, 0
		}
		parsed, err := parseJSValue(text)
		if err != nil {
			return text, 0
		}
		return parsed, 0
	default:
		return text, 0
	}
}

// parseEpoch reads Snowflake's "seconds.fraction" as the driver did: whole milliseconds, truncated.
func parseEpoch(text string) (time.Time, bool) {
	value, ok := new(big.Rat).SetString(strings.TrimSpace(text))
	if !ok {
		return time.Time{}, false
	}
	// Euclidean division by the always positive denominator is the floor the driver took
	seconds := new(big.Int).Div(value.Num(), value.Denom())
	if !seconds.IsInt64() {
		return time.Time{}, false
	}
	fraction := new(big.Rat).Sub(value, new(big.Rat).SetInt(seconds))
	millis := new(big.Int).Quo(new(big.Int).Mul(fraction.Num(), big.NewInt(1000)), fraction.Denom())
	return time.UnixMilli(seconds.Int64()*1000 + millis.Int64()), true
}

// Moment's year token, which the driver's default format used
func momentYear(year int) string {
	switch {
	case year > 9999:
		return "+" + strconv.Itoa(year)
	case year < 0:
		return fmt.Sprintf("-%04d", -year)
	default:
		return fmt.Sprintf("%04d", year)
	}
}

// With no output format parameter the driver fell back to Moment's default format, which ends in Z for a zero
// offset and in +HH:MM otherwise.
func formatMomentDefault(t time.Time) string {
	base := momentYear(t.Year()) + t.Format("-01-02T15:04:05")
	_, offset := t.Zone()
	if offset == 0 {
		return base + "Z"
	}
	sign := "+"
	if offset < 0 {
		sign = "-"
		offset = -offset
	}
	return fmt.Sprintf("%s%s%02d:%02d", base, sign, offset/3600, offset%3600/60)
}

// A TIMESTAMP_TZ arrives as "seconds.fraction index", where the index is the offset in minutes plus 1440.
func formatTimestampTz(text string) string {
	parts := strings.Fields(text)
	if len(parts) != 2 {
		return text
	}
	instant, ok := parseEpoch(parts[0])
	if !ok {
		return text
	}
	index, err := strconv.Atoi(parts[1])
	if err != nil || index < 0 || index > 2880 {
		return text
	}
	offsetMinutes := index - 1440
	return formatMomentDefault(instant.In(time.FixedZone("", offsetMinutes*60)))
}

// The platform cut a DATE to Date.toISOString().slice(0, 10).
func formatDate(text string) string {
	days, err := strconv.ParseFloat(strings.TrimSpace(text), 64)
	if err != nil || math.IsNaN(days) || math.IsInf(days, 0) {
		return text
	}
	t := time.UnixMilli(int64(days * 86400 * 1000)).UTC()
	year := t.Year()
	var iso string
	if year >= 0 && year <= 9999 {
		iso = fmt.Sprintf("%04d", year)
	} else if year < 0 {
		iso = fmt.Sprintf("-%06d", -year)
	} else {
		iso = fmt.Sprintf("+%06d", year)
	}
	iso += t.Format("-01-02T15:04:05.000Z")
	return iso[:10]
}

// JSON.stringify of a Node Buffer
type bufferValue struct {
	Type string `json:"type"`
	Data []int  `json:"data"`
}

func bufferJSON(data []byte) bufferValue {
	values := make([]int, len(data))
	for i, b := range data {
		values[i] = int(b)
	}
	return bufferValue{Type: "Buffer", Data: values}
}

// jsObject is an object as JSON.parse builds it: integer keys first in ascending order, then the rest in the order
// they appeared, with a repeated key keeping its first place and its last value.
type jsObject struct {
	keys   []string
	values map[string]any
}

func isArrayIndex(key string) (uint64, bool) {
	if key == "" || (len(key) > 1 && key[0] == '0') {
		return 0, false
	}
	n, err := strconv.ParseUint(key, 10, 32)
	if err != nil || n == math.MaxUint32 {
		return 0, false
	}
	return n, true
}

func (o *jsObject) set(key string, value any) {
	if _, exists := o.values[key]; !exists {
		o.keys = append(o.keys, key)
	}
	o.values[key] = value
}

func (o *jsObject) orderedKeys() []string {
	var indices, named []string
	for _, key := range o.keys {
		if _, ok := isArrayIndex(key); ok {
			indices = append(indices, key)
		} else {
			named = append(named, key)
		}
	}
	sort.Slice(indices, func(i, j int) bool {
		a, _ := isArrayIndex(indices[i])
		b, _ := isArrayIndex(indices[j])
		return a < b
	})
	return append(indices, named...)
}

func (o *jsObject) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, key := range o.orderedKeys() {
		if i > 0 {
			buf.WriteByte(',')
		}
		encodedKey, err := marshalJS(key)
		if err != nil {
			return nil, err
		}
		buf.Write(encodedKey)
		buf.WriteByte(':')
		encodedValue, err := marshalJS(o.values[key])
		if err != nil {
			return nil, err
		}
		buf.Write(encodedValue)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// jsNumber is a JavaScript number, which prints -0 as 0
type jsNumber float64

func (n jsNumber) MarshalJSON() ([]byte, error) {
	if n == 0 {
		return []byte("0"), nil
	}
	return json.Marshal(float64(n))
}

func marshalJS(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

var errTrailingData = errors.New("unexpected data after the JSON value")

// parseJSValue parses JSON the way JSON.parse does, including its key order and its loss of integer precision.
func parseJSValue(text string) (any, error) {
	decoder := json.NewDecoder(strings.NewReader(text))
	value, err := decodeJSValue(decoder)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errTrailingData
	}
	return value, nil
}

func decodeJSValue(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	switch t := token.(type) {
	case json.Delim:
		switch t {
		case '{':
			object := &jsObject{values: map[string]any{}}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, fmt.Errorf("invalid object key %v", keyToken)
				}
				value, err := decodeJSValue(decoder)
				if err != nil {
					return nil, err
				}
				object.set(key, value)
			}
			if _, err := decoder.Token(); err != nil {
				return nil, err
			}
			return object, nil
		case '[':
			array := []any{}
			for decoder.More() {
				value, err := decodeJSValue(decoder)
				if err != nil {
					return nil, err
				}
				array = append(array, value)
			}
			if _, err := decoder.Token(); err != nil {
				return nil, err
			}
			return array, nil
		}
		return nil, fmt.Errorf("unexpected delimiter %v", t)
	case float64:
		return jsNumber(t), nil
	default:
		return t, nil
	}
}
