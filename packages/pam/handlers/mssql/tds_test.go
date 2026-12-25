package mssql

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/stretchr/testify/require"
)

// wholeResponseOutcome is how the proxy read a response's outcome before it read one a packet at a time: over the
// whole response, once it had all arrived.
func wholeResponseOutcome(payload []byte) (hasError bool, errorMsg string, rowsAffected int64) {
	if len(payload) < 2 {
		return false, "", 0
	}

	i := 0
	for i < len(payload) {
		token := payload[i]
		i++

		switch token {
		case TokenError:
			// ERROR token format:
			// 1 byte token (0xAA)
			// 2 bytes length (not including token and length)
			// 4 bytes error number
			// 1 byte state
			// 1 byte class (severity)
			// 2 bytes message length (in characters)
			// variable message (UTF-16LE)
			// ... more fields follow
			if i+8 > len(payload) {
				return true, "error parsing response", 0
			}
			length := int(binary.LittleEndian.Uint16(payload[i : i+2]))
			if i+2+length > len(payload) {
				return true, "error parsing response", 0
			}

			errorNum := binary.LittleEndian.Uint32(payload[i+2 : i+6])
			msgLen := int(binary.LittleEndian.Uint16(payload[i+8 : i+10]))

			if i+10+msgLen*2 > len(payload) {
				return true, fmt.Sprintf("error %d", errorNum), 0
			}

			// Extract UTF-16LE message
			msgBytes := payload[i+10 : i+10+msgLen*2]
			runes := make([]rune, 0, msgLen)
			for j := 0; j+1 < len(msgBytes); j += 2 {
				r := rune(binary.LittleEndian.Uint16(msgBytes[j:]))
				if r == 0 {
					break
				}
				runes = append(runes, r)
			}
			errorMsg = string(runes)
			hasError = true
			i += 2 + length

		case TokenDone, TokenDoneProc, TokenDoneInProc:
			// DONE token format:
			// 1 byte token
			// 2 bytes status
			// 2 bytes curcmd
			// 8 bytes done row count (only if DONE_COUNT flag is set)
			if i+4 > len(payload) {
				break
			}
			status := binary.LittleEndian.Uint16(payload[i : i+2])
			i += 4 // skip status and curcmd

			// Check if DONE_COUNT flag (0x10) is set
			if status&0x10 != 0 && i+8 <= len(payload) {
				rowsAffected = int64(binary.LittleEndian.Uint64(payload[i : i+8]))
				i += 8
			}

			// Check if DONE_ERROR flag (0x02) is set
			if status&0x02 != 0 {
				hasError = true
				if errorMsg == "" {
					errorMsg = "query failed"
				}
			}

		case TokenInfo:
			// INFO token has same structure as ERROR, skip it
			if i+2 > len(payload) {
				return hasError, errorMsg, rowsAffected
			}
			length := int(binary.LittleEndian.Uint16(payload[i : i+2]))
			i += 2 + length

		default:
			// Unknown token - we can't reliably skip it without knowing its length
			// Just continue scanning for known tokens
			continue
		}
	}

	return hasError, errorMsg, rowsAffected
}

type outcome struct {
	HasError     bool
	ErrorMsg     string
	RowsAffected int64
}

func TestResponseOutcomeMatchesReadingTheWholeResponse(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	compared := 0
	for range 20000 {
		response := randomResponse(rng)
		want, ok := wholeOutcome(response)
		if !ok {
			// The old reader read past the end of an ERROR token cut off within its first ten bytes
			continue
		}
		compared++

		packets := splitIntoPackets(rng, response)
		var o responseOutcome
		for _, packet := range packets {
			o.add(packet)
		}
		var got outcome
		got.HasError, got.ErrorMsg, got.RowsAffected = o.result()
		require.Equal(t, want, got, "response %x in packets of %v bytes", response, packetSizes(packets))
	}
	require.Greater(t, compared, 18000)
}

func TestResponseOutcomeHoldsNoMoreThanATokenAPacketCutOff(t *testing.T) {
	// The longest a token can need is an ERROR token whose message length is the most two bytes can hold
	const longestToken = 1 + 10 + 2*0xFFFF

	rng := rand.New(rand.NewSource(2))
	var o responseOutcome
	packet := make([]byte, 4096)
	for range 4 << 10 {
		rng.Read(packet)
		o.add(packet)
		require.Less(t, len(o.pending), longestToken)
	}
}

func TestProxyRecordsTheOutcomeOfAResponseSpreadOverPackets(t *testing.T) {
	rows := bytes.Repeat([]byte{0x01}, 4090)
	for _, tc := range []struct {
		name     string
		response []byte
		want     string
	}{
		{
			name:     "rows affected",
			response: append(append(rows, doneToken(TokenDone, 0x10, 3)...), doneToken(TokenDone, 0x10, 7)...),
			want:     "OK (7 rows affected)",
		},
		{
			name:     "error",
			response: append(append(rows, errorToken(208, "Invalid object name 'nope'.")...), doneToken(TokenDone, 0x02, 0)...),
			want:     "ERROR: Invalid object name 'nope'.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logger := &webaccesstest.RecordingLogger{}
			proxy := NewMssqlProxy(MssqlProxyConfig{SessionID: "test", SessionLogger: logger})
			proxy.pendingQuery = &pendingQuery{sql: "UPDATE t SET x = 1", timestamp: time.Now()}

			serverEnd, server := net.Pipe()
			client, clientEnd := net.Pipe()
			t.Cleanup(func() {
				serverEnd.Close()
				clientEnd.Close()
			})
			require.NoError(t, serverEnd.SetDeadline(time.Now().Add(10*time.Second)))
			require.NoError(t, clientEnd.SetDeadline(time.Now().Add(10*time.Second)))
			go proxy.proxyToClient(server, client, make(chan error, 1))

			var forwarded []byte
			for start := 0; start < len(tc.response); start += 4096 {
				payload := tc.response[start:min(start+4096, len(tc.response))]
				packet := &TDSPacket{Type: PacketTypeTabularResult, Payload: payload}
				if start+4096 >= len(tc.response) {
					packet.Status = StatusEOM
				}
				require.NoError(t, packet.Write(serverEnd))
				got, err := ReadPacket(clientEnd)
				require.NoError(t, err)
				forwarded = append(forwarded, got.Payload...)
			}

			require.Equal(t, tc.response, forwarded)
			require.Len(t, logger.Entries, 1)
			require.Equal(t, "UPDATE t SET x = 1", logger.Entries[0].Input)
			require.Equal(t, tc.want, logger.Entries[0].Output)
		})
	}
}

func wholeOutcome(response []byte) (got outcome, ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	// Without spare capacity, reading past the end panics instead of reading whatever the buffer held there
	got.HasError, got.ErrorMsg, got.RowsAffected = wholeResponseOutcome(response[:len(response):len(response)])
	return got, true
}

func randomResponse(rng *rand.Rand) []byte {
	var b []byte
	for range rng.Intn(12) {
		switch rng.Intn(6) {
		case 0:
			// Row data can hold any byte, the token bytes included
			b = append(b, randomBytes(rng, rng.Intn(300))...)
		case 1:
			status := uint16(rng.Intn(1 << 5))
			b = append(b, doneToken([]byte{TokenDone, TokenDoneProc, TokenDoneInProc}[rng.Intn(3)], status, rng.Uint64())...)
		case 2:
			b = append(b, errorToken(rng.Uint32(), randomMessage(rng))...)
		case 3:
			// An ERROR token whose lengths don't match what follows
			b = append(b, TokenError)
			b = binary.LittleEndian.AppendUint16(b, uint16(randomLength(rng)))
			b = binary.LittleEndian.AppendUint32(b, rng.Uint32())
			b = append(b, byte(rng.Intn(256)), byte(rng.Intn(256)))
			b = binary.LittleEndian.AppendUint16(b, uint16(randomLength(rng)))
			b = append(b, randomBytes(rng, rng.Intn(400))...)
		case 4:
			length := randomLength(rng)
			b = append(b, TokenInfo)
			b = binary.LittleEndian.AppendUint16(b, uint16(length))
			b = append(b, randomBytes(rng, min(length, rng.Intn(3000)))...)
		case 5:
			b = append(b, []byte{TokenError, TokenInfo, TokenDone, TokenDoneProc, TokenDoneInProc}[rng.Intn(5)])
		}
	}
	if len(b) > 0 && rng.Intn(3) == 0 {
		b = b[:rng.Intn(len(b))]
	}
	return b
}

func randomLength(rng *rand.Rand) int {
	switch rng.Intn(4) {
	case 0:
		return rng.Intn(12)
	case 1:
		return rng.Intn(200)
	case 2:
		return rng.Intn(3000)
	default:
		return rng.Intn(0x10000)
	}
}

func randomBytes(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	rng.Read(b)
	return b
}

func randomMessage(rng *rand.Rand) string {
	runes := make([]rune, rng.Intn(40))
	for i := range runes {
		switch rng.Intn(4) {
		case 0:
			runes[i] = rune(rng.Intn(0x10000))
		case 1:
			runes[i] = 0
		default:
			runes[i] = rune('a' + rng.Intn(26))
		}
	}
	return string(runes)
}

func doneToken(token byte, status uint16, rows uint64) []byte {
	b := []byte{token}
	b = binary.LittleEndian.AppendUint16(b, status)
	b = binary.LittleEndian.AppendUint16(b, 0xC1)
	if status&0x10 != 0 {
		b = binary.LittleEndian.AppendUint64(b, rows)
	}
	return b
}

// errorToken is an ERROR token as SQL Server sends one, with the server and procedure names and the line number
// after the message.
func errorToken(number uint32, message string) []byte {
	units := utf16.Encode([]rune(message))
	var body []byte
	body = binary.LittleEndian.AppendUint32(body, number)
	body = append(body, 1, 16)
	body = binary.LittleEndian.AppendUint16(body, uint16(len(units)))
	for _, unit := range units {
		body = binary.LittleEndian.AppendUint16(body, unit)
	}
	server := utf16.Encode([]rune("sql1"))
	body = append(body, byte(len(server)))
	for _, unit := range server {
		body = binary.LittleEndian.AppendUint16(body, unit)
	}
	body = append(body, 0)
	body = binary.LittleEndian.AppendUint32(body, 1)

	b := []byte{TokenError}
	b = binary.LittleEndian.AppendUint16(b, uint16(len(body)))
	return append(b, body...)
}

func splitIntoPackets(rng *rand.Rand, response []byte) [][]byte {
	largest := []int{1, 4, 16, 64, 512, 4096}[rng.Intn(6)]
	var packets [][]byte
	for len(response) > 0 {
		n := min(rng.Intn(largest+1), len(response))
		packets = append(packets, response[:n])
		response = response[n:]
	}
	if rng.Intn(4) == 0 {
		packets = append(packets, nil)
	}
	return packets
}

func packetSizes(packets [][]byte) []int {
	sizes := make([]int, len(packets))
	for i, packet := range packets {
		sizes[i] = len(packet)
	}
	return sizes
}
