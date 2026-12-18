package mssql

import (
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
)

// The arithmetic below follows tedious's value parser operation for operation, in doubles, so every value is the
// number or Date it produced.

var oneThird = 1 / float64(3)

// threeAndAThird is computed at run time, as JavaScript computed 3 + 1 / 3.
var threeAndAThird = 3 + oneThird

const twoTo32 = float64(1 << 32)

// powersOfTen are the doubles nearest each power of ten, which is what Math.pow(10, n) gives.
var powersOfTen = func() [39]float64 {
	var out [39]float64
	for i := range out {
		out[i], _ = strconv.ParseFloat("1e"+strconv.Itoa(i), 64)
	}
	return out
}()

func jsRound(v float64) float64 {
	return math.Floor(float64(v + 0.5))
}

func decodeFixed(typeName string, b []byte, skip bool) any {
	if skip {
		return nil
	}
	switch typeName {
	case "TinyInt":
		return float64(b[0])
	case "Bit":
		return b[0] != 0
	case "SmallInt":
		return float64(int16(binary.LittleEndian.Uint16(b)))
	case "Int":
		return float64(int32(binary.LittleEndian.Uint32(b)))
	case "BigInt":
		return strconv.FormatInt(int64(binary.LittleEndian.Uint64(b)), 10)
	case "Real":
		return float64(math.Float32frombits(binary.LittleEndian.Uint32(b)))
	case "Float":
		return math.Float64frombits(binary.LittleEndian.Uint64(b))
	case "SmallMoney":
		return float64(int32(binary.LittleEndian.Uint32(b))) / 10000
	case "Money":
		high := float64(int32(binary.LittleEndian.Uint32(b)))
		low := float64(binary.LittleEndian.Uint32(b[4:]))
		return float64(low+float64(twoTo32*high)) / 10000
	case "SmallDateTime":
		days := int64(binary.LittleEndian.Uint16(b))
		minutes := int64(binary.LittleEndian.Uint16(b[2:]))
		return jsDate{ms: utcEpoch1900 + days*msPerDay + minutes*60000}
	case "DateTime":
		days := int64(int32(binary.LittleEndian.Uint32(b)))
		threeHundredths := float64(int32(binary.LittleEndian.Uint32(b[4:])))
		ms := jsRound(float64(threeHundredths * threeAndAThird))
		return jsDate{ms: utcEpoch1900 + days*msPerDay + int64(ms)}
	}
	panic(protocolError{err: fmt.Errorf("Invalid type %s", typeName)})
}

func uintLE(b []byte) int64 {
	var v int64
	for i := len(b) - 1; i >= 0; i-- {
		v = v<<8 | int64(b[i])
	}
	return v
}

// timeTicks reads a time part, in 100 ns units since midnight.
func timeTicks(b []byte, scale int) int64 {
	switch len(b) {
	case 3, 4, 5:
	default:
		panic(protocolError{err: fmt.Errorf("unsupported time length %d", len(b))})
	}
	value := uintLE(b)
	for i := scale; i < 7; i++ {
		value *= 10
	}
	return value
}

func dateMs(b []byte) int64 {
	return utcEpoch2000 + (uintLE(b)-730119)*msPerDay
}

func decodeTemporal(typeName string, b []byte, scale int) any {
	switch typeName {
	case "Date":
		if len(b) < 3 {
			panic(protocolError{err: fmt.Errorf("unsupported date length %d", len(b))})
		}
		return jsDate{ms: dateMs(b[:3])}
	case "Time":
		ticks := timeTicks(b, scale)
		return jsDate{ms: ticks / 10000, ticks: ticks % 10000}
	case "DateTime2", "DateTimeOffset":
		dateAt := len(b) - 3
		if typeName == "DateTimeOffset" {
			dateAt = len(b) - 5
		}
		if dateAt < 3 {
			panic(protocolError{err: fmt.Errorf("unsupported %s length %d", typeName, len(b))})
		}
		ticks := timeTicks(b[:dateAt], scale)
		return jsDate{ms: dateMs(b[dateAt:dateAt+3]) + ticks/10000, ticks: ticks % 10000}
	}
	panic(protocolError{err: fmt.Errorf("Invalid type %s", typeName)})
}

func decodeNumeric(b []byte, scale int) any {
	sign := float64(-1)
	if b[0] == 1 {
		sign = 1
	}
	d := func(i int) float64 { return float64(binary.LittleEndian.Uint32(b[1+4*i:])) }
	var value float64
	switch len(b) {
	case 5:
		value = d(0)
	case 9:
		value = float64(twoTo32*d(1)) + d(0)
	case 13:
		value = float64(d(0)+float64(twoTo32*d(1))) + float64(twoTo32*twoTo32*d(2))
	case 17:
		value = float64(float64(d(0)+float64(twoTo32*d(1)))+float64(twoTo32*twoTo32*d(2))) + float64(twoTo32*twoTo32*twoTo32*d(3))
	default:
		panic(protocolError{err: fmt.Errorf("Unsupported numeric dataLength %d", len(b))})
	}
	if scale < 0 || scale >= len(powersOfTen) {
		scale = 0
	}
	return float64(value*sign) / powersOfTen[scale]
}

// decodeVariant reads a sql_variant as tedious did: the value of its base type.
func decodeVariant(b []byte) any {
	if len(b) < 2 || len(b) < 2+int(b[1]) {
		panic(protocolError{err: fmt.Errorf("invalid sql_variant")})
	}
	baseType, propBytes := b[0], int(b[1])
	props := b[2 : 2+propBytes]
	data := b[2+propBytes:]
	name, ok := typeNames[baseType]
	if !ok {
		panic(protocolError{err: fmt.Errorf("Invalid type!")})
	}
	need := func(dataBytes, propBytes int) {
		if len(data) < dataBytes || len(props) < propBytes {
			panic(protocolError{err: fmt.Errorf("invalid sql_variant")})
		}
	}
	switch name {
	case "UniqueIdentifier":
		need(16, 0)
		return guidString(data[:16])
	case "Bit", "TinyInt", "SmallInt", "Int", "BigInt", "SmallDateTime", "DateTime", "Real", "Float", "SmallMoney", "Money":
		need(fixedLength(name), 0)
		return decodeFixed(name, data[:fixedLength(name)], false)
	case "Date":
		need(3, 0)
		return jsDate{ms: dateMs(data[:3])}
	case "Time", "DateTime2", "DateTimeOffset":
		need(0, 1)
		return decodeTemporal(name, data, int(props[0]))
	case "VarBinary", "Binary":
		return data
	case "NumericN", "DecimalN":
		need(1, 2)
		return decodeNumeric(data, int(props[1]))
	case "VarChar", "Char":
		need(0, 7)
		return parseCollation(props[2:7]).decode(data)
	case "NVarChar", "NChar":
		return decodeUCS2(data)
	}
	panic(protocolError{err: fmt.Errorf("Invalid type!")})
}
