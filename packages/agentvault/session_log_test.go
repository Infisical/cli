package agentvault

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
	zlog "github.com/rs/zerolog/log"
)

type shipperCall struct {
	kind      string
	sessionID string
	chunkID   string
	url       string
	bytes     int
	records   int
	body      []byte
	final     bool
}

type scriptedResult struct {
	url string
	err error
}

type fakeShipper struct {
	mu sync.Mutex

	calls []shipperCall

	postResults []scriptedResult
	putResults  []error

	postDefault scriptedResult
	putDefault  error

	nextURL int

	delay time.Duration
}

func (f *fakeShipper) createChunk(_ context.Context, final bool, sessionID string, req api.CreateAgentVaultSessionLogChunkRequest) (api.CreateAgentVaultSessionLogChunkResponse, error) {
	time.Sleep(f.delay)
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, shipperCall{kind: "post", sessionID: sessionID, chunkID: req.ChunkID, bytes: req.CiphertextBytes, records: req.RecordCount, final: final})
	post := len(f.calls) - 1

	result := f.postDefault
	if len(f.postResults) > 0 {
		result = f.postResults[0]
		f.postResults = f.postResults[1:]
	}
	if result.err != nil {
		return api.CreateAgentVaultSessionLogChunkResponse{}, result.err
	}
	url := result.url
	if url == "" {
		f.nextURL++
		url = fmt.Sprintf("https://bucket.example/put/%d", f.nextURL)
	}
	f.calls[post].url = url
	return api.CreateAgentVaultSessionLogChunkResponse{UploadURL: url, ExpiresInSeconds: 300}, nil
}

// Opens each upload with the test key and counts the records in it, in upload order.
func (f *fakeShipper) uploadedRecordCounts(t *testing.T) []int {
	t.Helper()
	var counts []int
	for _, records := range f.uploadedRecords(t) {
		counts = append(counts, len(records))
	}
	return counts
}

// Opens each upload with the test key, in upload order.
func (f *fakeShipper) uploadedRecords(t *testing.T) [][]sessionLogRecord {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()

	posted := make(map[string]shipperCall)
	for _, call := range f.calls {
		if call.kind == "post" {
			posted[call.url] = call
		}
	}
	block, _ := aes.NewCipher(make([]byte, 32))
	gcm, _ := cipher.NewGCM(block)
	var uploads [][]sessionLogRecord
	for _, call := range f.calls {
		if call.kind != "put" {
			continue
		}
		post := posted[call.url]
		plaintext, err := gcm.Open(nil, call.body[:sessionLogIVBytes], call.body[sessionLogIVBytes:], buildSessionLogAAD(post.sessionID, post.chunkID))
		if err != nil {
			t.Fatalf("the upload to %s does not open: %v", call.url, err)
		}
		var records []sessionLogRecord
		if err := json.Unmarshal(plaintext, &records); err != nil {
			t.Fatalf("the upload to %s is not a record list: %v", call.url, err)
		}
		if post.records != len(records) {
			t.Fatalf("the chunk uploaded to %s reported %d records but carries %d", call.url, post.records, len(records))
		}
		uploads = append(uploads, records)
	}
	return uploads
}

func (f *fakeShipper) putObject(_ context.Context, url string, ciphertext []byte) error {
	time.Sleep(f.delay)
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, shipperCall{kind: "put", url: url, bytes: len(ciphertext), body: append([]byte(nil), ciphertext...)})

	if len(f.putResults) > 0 {
		err := f.putResults[0]
		f.putResults = f.putResults[1:]
		return err
	}
	return f.putDefault
}

func (f *fakeShipper) kinds() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.calls))
	for i, call := range f.calls {
		out[i] = call.kind
	}
	return out
}

func (f *fakeShipper) posts() []shipperCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []shipperCall
	for _, call := range f.calls {
		if call.kind == "post" {
			out = append(out, call)
		}
	}
	return out
}

func (f *fakeShipper) puts() []shipperCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []shipperCall
	for _, call := range f.calls {
		if call.kind == "put" {
			out = append(out, call)
		}
	}
	return out
}

func apiErr(status int, name string) error {
	return &api.APIError{StatusCode: status, Name: name, Operation: "CallCreateAgentVaultSessionLogChunk"}
}

func testGrant(sessionID string) *sessionLogGrant {
	return newSessionLogGrant(sessionID, make([]byte, 32))
}

func newTestLog(shipper sessionLogShipper) (log *sessionLogRecorder, advance func(time.Duration), tick func()) {
	log = newSessionLogRecorder("proxy-1", shipper)
	now := time.Date(2026, 9, 16, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	log.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance = func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}
	tick = func() {
		advance(sessionLogFlushInterval)
		log.flush(context.Background(), flushTick)
	}
	return log, advance, tick
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// Captures the proxy's log for the rest of the test and returns the drop warnings written so far.
func captureDropWarnings(t *testing.T) func() []map[string]any {
	t.Helper()
	out := &lockedBuffer{}
	restore := zlog.Logger
	zlog.Logger = zerolog.New(out)
	t.Cleanup(func() { zlog.Logger = restore })
	return func() []map[string]any {
		out.mu.Lock()
		defer out.mu.Unlock()
		var warnings []map[string]any
		for _, line := range strings.Split(strings.TrimSpace(out.buf.String()), "\n") {
			var entry map[string]any
			if json.Unmarshal([]byte(line), &entry) != nil {
				continue
			}
			if entry["level"] == "warn" && strings.Contains(fmt.Sprint(entry["message"]), "wasn't recorded") {
				warnings = append(warnings, entry)
			}
		}
		return warnings
	}
}

func aRecord(host string) sessionLogRecord {
	return sessionLogRecord{Method: "GET", Host: host, Port: "443", Path: "/zen", Status: 200, Decision: decisionPassthrough}
}

func TestRecordingIsANoOpWithoutALogOrAGrant(t *testing.T) {
	var nilLog *sessionLogRecorder
	nilLog.record(testGrant("s1"), aRecord("api.github.com"))

	log, _, _ := newTestLog(&fakeShipper{})
	log.record(nil, aRecord("api.github.com"))
	if len(log.spools) != 0 {
		t.Fatal("a nil grant created a spool; logging-off must cost nothing")
	}
}

func TestTheRingDropsTheOldestAndCountsIt(t *testing.T) {
	ring := newSessionLogRing(3)
	for i := 0; i < 5; i++ {
		ring.push(sessionLogRecord{Seq: uint64(i)})
	}

	if ring.len() != 3 {
		t.Fatalf("ring holds %d, capacity is 3", ring.len())
	}
	if ring.unreportedDrops != 2 {
		t.Fatalf("ring counted %d drops, expected 2", ring.unreportedDrops)
	}

	drained := ring.drain(10)
	if len(drained) != 3 || drained[0].Seq != 2 || drained[2].Seq != 4 {
		t.Fatalf("expected the three newest records 2,3,4; got %+v", drained)
	}
}

func TestTheRingAllocatesOnlyWhatItHolds(t *testing.T) {
	ring := newSessionLogRing(sessionLogSpoolCapacity)
	ring.push(sessionLogRecord{Seq: 0})

	if got := cap(ring.buf); got > sessionLogRingInitialSize {
		t.Fatalf("one record reserved room for %d, expected at most %d", got, sessionLogRingInitialSize)
	}

	ring.drain(10)
	if ring.buf != nil {
		t.Fatal("a drained ring kept its buffer; an idle session should hold nothing")
	}
}

func TestTheRingKeepsItsOrderWhileItGrowsPastAWrap(t *testing.T) {
	ring := newSessionLogRing(sessionLogSpoolCapacity)
	var next uint64
	push := func(n int) {
		for i := 0; i < n; i++ {
			ring.push(sessionLogRecord{Seq: next})
			next++
		}
	}

	push(sessionLogRingInitialSize)
	ring.drain(10)
	push(sessionLogRingInitialSize * 3)

	drained := ring.drain(sessionLogSpoolCapacity)
	if len(drained) != sessionLogRingInitialSize*4-10 {
		t.Fatalf("drained %d records, expected %d", len(drained), sessionLogRingInitialSize*4-10)
	}
	for i, rec := range drained {
		if rec.Seq != uint64(10+i) {
			t.Fatalf("record %d has seq %d, expected %d; growth reordered the ring", i, rec.Seq, 10+i)
		}
	}
	if ring.unreportedDrops != 0 {
		t.Fatalf("growth counted %d drops; nothing was over capacity", ring.unreportedDrops)
	}
}

func TestTheDropCountIsLoggedOnceAtTheNextSeal(t *testing.T) {
	warnings := captureDropWarnings(t)
	shipper := &fakeShipper{}
	log, _, tick := newTestLog(shipper)
	grant := testGrant("s1")

	for i := 0; i < sessionLogSpoolCapacity+50; i++ {
		log.record(grant, aRecord("api.github.com"))
	}
	log.flush(context.Background(), flushFinal)

	if len(shipper.posts()) == 0 {
		t.Fatal("nothing was shipped")
	}
	got := warnings()
	if len(got) != 1 || got[0]["sessionId"] != "s1" || got[0]["records"] != float64(50) {
		t.Fatalf("expected one warning for 50 records in s1, got %v", got)
	}

	log.record(grant, aRecord("api.github.com"))
	tick()
	if n := len(warnings()); n != 1 {
		t.Fatalf("the drops were logged %d times; once is the only report they get", n)
	}
}

func TestDropsLeftOnAnIdleSpoolAreLoggedWhenItIsForgotten(t *testing.T) {
	warnings := captureDropWarnings(t)
	log, advance, _ := newTestLog(&fakeShipper{})

	log.record(testGrant("s1"), aRecord("api.github.com"))
	log.flush(context.Background(), flushFinal)
	log.mu.Lock()
	log.spools["s1"].ring.unreportedDrops = 3
	log.mu.Unlock()

	advance(sessionLogIdleClose + time.Minute)
	log.flush(context.Background(), flushTick)

	if _, ok := log.spools["s1"]; ok {
		t.Fatal("the idle spool was not forgotten, so this test proves nothing")
	}
	got := warnings()
	if len(got) != 1 || got[0]["sessionId"] != "s1" || got[0]["records"] != float64(3) {
		t.Fatalf("expected one warning for 3 records in s1, got %v", got)
	}
}

func TestTheProxyWideFuseDropsTheNewestAndCountsThem(t *testing.T) {
	log, _, _ := newTestLog(&fakeShipper{})

	sessions := sessionLogTotalCapacity/sessionLogSpoolCapacity + 2
	for i := 0; i < sessions; i++ {
		grant := testGrant(fmt.Sprintf("s%d", i))
		for j := 0; j < sessionLogSpoolCapacity; j++ {
			log.record(grant, aRecord("api.github.com"))
		}
	}

	if log.unsealedRecords > sessionLogTotalCapacity {
		t.Fatalf("the proxy holds %d records, past the %d fuse", log.unsealedRecords, sessionLogTotalCapacity)
	}
	var counted uint64
	for _, spool := range log.spools {
		counted += spool.ring.unreportedDrops
	}
	if want := uint64(sessions*sessionLogSpoolCapacity - sessionLogTotalCapacity); counted != want {
		t.Fatalf("the fuse counted %d dropped requests, expected %d; nothing else reports them", counted, want)
	}
}

func aNativeRecord(output string) sessionLogRecord {
	kind := serviceKindSSH
	return sessionLogRecord{Method: "SSH", Host: "10.0.0.5", Port: "22", Decision: decisionBrokered, ServiceType: &kind, Native: &nativeDetail{Output: output}}
}

func TestTheProxyWideByteCapDropsTheNewestAndCountsThem(t *testing.T) {
	log, _, _ := newTestLog(&fakeShipper{})
	output := strings.Repeat("y", nativeLogOutputCap)
	perSession := sessionLogSpoolBytes/aNativeRecordSize(output) + 3

	sessions := sessionLogTotalBytes/sessionLogSpoolBytes + 2
	for i := 0; i < sessions; i++ {
		grant := testGrant(fmt.Sprintf("s%d", i))
		for j := 0; j < perSession; j++ {
			log.record(grant, aNativeRecord(output))
		}
	}

	if log.unsealedBytes > sessionLogTotalBytes {
		t.Fatalf("the proxy holds %d bytes, past the %d cap", log.unsealedBytes, sessionLogTotalBytes)
	}
	var held int
	for _, spool := range log.spools {
		held += spool.ring.bytes
	}
	if held != log.unsealedBytes {
		t.Fatalf("the rings hold %d bytes but the recorder counts %d", held, log.unsealedBytes)
	}
	// Past the cap new rows are refused, so the first session keeps its rows and the last one gets none.
	if first := log.spools["s0"]; first.ring.len() == 0 {
		t.Fatal("the first session lost its rows to the proxy-wide cap; it must refuse the newest instead")
	}
	last := log.spools[fmt.Sprintf("s%d", sessions-1)]
	if last.ring.len() != 0 || last.ring.unreportedDrops != uint64(perSession) {
		t.Fatalf("the last session holds %d rows and counted %d drops, want none held and %d counted", last.ring.len(), last.ring.unreportedDrops, perSession)
	}
}

func aNativeRecordSize(output string) int {
	rec := aNativeRecord(output)
	return rec.estimateSize()
}

// A few large rows reach the byte trigger long before the row count, and must be sealed without waiting for the tick.
func TestReachingTheFlushBytesWakesTheLoop(t *testing.T) {
	shipper := &fakeShipper{}
	log, _, _ := newTestLog(shipper)
	grant := testGrant("s1")
	output := strings.Repeat("y", nativeLogOutputCap)
	toWake := (sessionLogFlushBytes + aNativeRecordSize(output) - 1) / aNativeRecordSize(output)

	for i := 0; i < toWake-1; i++ {
		log.record(grant, aNativeRecord(output))
	}
	if len(log.wake) != 0 {
		t.Fatalf("the loop was woken with %d records under the byte trigger", toWake-1)
	}
	log.record(grant, aNativeRecord(output))
	if len(log.wake) != 1 {
		t.Fatalf("the wake channel holds %d after %d bytes, expected one wake-up", len(log.wake), log.unsealedBytes)
	}

	log.flush(context.Background(), flushWake)
	var shipped int
	for _, count := range shipper.uploadedRecordCounts(t) {
		shipped += count
	}
	if shipped != toWake {
		t.Fatalf("the wake shipped %d records, want all %d", shipped, toWake)
	}
}

// Dropped rows are reported in the proxy's own log only: a note in the session would show as a request that never
// happened.
func TestDroppedRowsAreReportedOnlyInTheProxysLog(t *testing.T) {
	logs := captureLogs(t)
	shipper := &fakeShipper{}
	log, _, _ := newTestLog(shipper)
	grant := testGrant("s1")
	output := strings.Repeat("y", nativeLogOutputCap)
	rows := sessionLogSpoolBytes/aNativeRecordSize(output) + 3

	for i := 0; i < rows; i++ {
		log.record(grant, aNativeRecord(output))
	}
	dropped := log.spools["s1"].ring.unreportedDrops
	if dropped == 0 {
		t.Fatal("nothing was dropped, so this test proves nothing")
	}
	log.flush(context.Background(), flushFinal)

	for _, upload := range shipper.uploadedRecords(t) {
		for _, rec := range upload {
			if rec.Native != nil && rec.Native.Note != "" {
				t.Fatalf("the session holds a note %q, want the drops reported only in the proxy's log", rec.Native.Note)
			}
		}
	}
	if !strings.Contains(logs.String(), "some activity wasn't recorded in the session log") ||
		!strings.Contains(logs.String(), fmt.Sprintf(`"records":%d`, dropped)) {
		t.Fatalf("the proxy's log doesn't report the %d dropped rows: %s", dropped, logs.String())
	}
}

func TestAChunkIsPostedBeforeItIsUploaded(t *testing.T) {
	shipper := &fakeShipper{}
	log, _, _ := newTestLog(shipper)

	log.record(testGrant("s1"), aRecord("api.github.com"))
	log.flush(context.Background(), flushFinal)

	if got := shipper.kinds(); len(got) != 2 || got[0] != "post" || got[1] != "put" {
		t.Fatalf("call order was %v, expected post then put", got)
	}
	if posts := shipper.posts(); posts[0].sessionID != "s1" {
		t.Fatalf("posted under session %q", posts[0].sessionID)
	}
	if puts := shipper.puts(); puts[0].bytes != shipper.posts()[0].bytes {
		t.Fatalf("uploaded %d bytes after declaring %d", puts[0].bytes, shipper.posts()[0].bytes)
	}
}

func TestAnUploadThatFailsInAnOutageRetriesWithTheSameLink(t *testing.T) {
	for _, putErr := range []error{errors.New("connection reset"), &s3UploadError{status: 503, code: "SlowDown"}} {
		shipper := &fakeShipper{putResults: []error{putErr}}
		log, _, tick := newTestLog(shipper)

		log.record(testGrant("s1"), aRecord("api.github.com"))
		tick()
		tick()

		if got := len(shipper.posts()); got != 1 {
			t.Fatalf("%v: asked for %d upload links, want the first one reused", putErr, got)
		}
		puts := shipper.puts()
		if len(puts) != 2 {
			t.Fatalf("%v: expected a second upload attempt, saw %d", putErr, len(puts))
		}
		if puts[0].url != puts[1].url {
			t.Fatalf("%v: the retry went to %q, not the link it already had %q", putErr, puts[1].url, puts[0].url)
		}
	}
}

func TestARefusedUploadAsksForANewLinkForTheSameChunk(t *testing.T) {
	shipper := &fakeShipper{putResults: []error{&s3UploadError{status: 403, code: "AccessDenied"}}}
	log, _, tick := newTestLog(shipper)

	log.record(testGrant("s1"), aRecord("api.github.com"))
	tick()
	tick()

	posts := shipper.posts()
	if len(posts) != 2 {
		t.Fatalf("expected a new upload link after the bucket refused, saw %d link requests", len(posts))
	}
	if posts[0].chunkID != posts[1].chunkID {
		t.Fatalf("the new link is for a different chunk id: %q then %q", posts[0].chunkID, posts[1].chunkID)
	}
	if len(shipper.puts()) != 2 {
		t.Fatalf("expected a second upload attempt, saw %d", len(shipper.puts()))
	}
}

func TestASessionThatIsGoneIsDropped(t *testing.T) {
	shipper := &fakeShipper{postResults: []scriptedResult{{err: apiErr(http.StatusNotFound, infisicalNotFoundName)}}}
	log, _, tick := newTestLog(shipper)

	log.record(testGrant("s1"), aRecord("api.github.com"))
	tick()

	if _, ok := log.spools["s1"]; ok {
		t.Fatal("the spool survived a session the server no longer knows")
	}

	tick()
	if len(shipper.posts()) != 1 {
		t.Fatal("the dropped spool was retried")
	}
}

func TestA404ThatIsNotInfisicalsNotFoundIsRetried(t *testing.T) {
	shipper := &fakeShipper{postResults: []scriptedResult{{err: apiErr(http.StatusNotFound, "")}}}
	log, _, tick := newTestLog(shipper)

	log.record(testGrant("s1"), aRecord("api.github.com"))
	tick()

	spool, ok := log.spools["s1"]
	if !ok {
		t.Fatal("an unnamed 404 dropped the whole session")
	}
	if len(spool.pending) != 1 {
		t.Fatalf("the chunk was not kept for a retry (pending %d)", len(spool.pending))
	}

	tick()
	if len(shipper.puts()) != 1 {
		t.Fatal("the chunk was not shipped once the route answered again")
	}
}

func TestARejectedProxyTokenKeepsEverything(t *testing.T) {
	shipper := &fakeShipper{postDefault: scriptedResult{err: apiErr(http.StatusUnauthorized, proxyTokenRejectedName)}}
	log, _, tick := newTestLog(shipper)

	log.record(testGrant("s1"), aRecord("api.github.com"))
	tick()

	spool, ok := log.spools["s1"]
	if !ok {
		t.Fatal("the spool was dropped on a rejected proxy token")
	}
	if len(spool.pending) != 1 {
		t.Fatalf("the sealed chunk was not kept, pending holds %d", len(spool.pending))
	}
}

func TestBeingSwitchedOffDropsWhatWasHeld(t *testing.T) {
	shipper := &fakeShipper{postResults: []scriptedResult{{err: apiErr(400, sessionLogDisabledName)}}}
	log, _, tick := newTestLog(shipper)
	grant := testGrant("s1")

	log.record(grant, aRecord("api.github.com"))
	log.record(grant, aRecord("api.github.com"))
	tick()

	spool := log.spools["s1"]
	if !log.hold.off || len(spool.pending) != 0 || spool.ring.len() != 0 {
		t.Fatalf("switched off=%v, pending=%d, ring=%d; expected everything held to be dropped",
			log.hold.off, len(spool.pending), spool.ring.len())
	}
	if log.unsealedRecords != 0 || log.sealedBytes != 0 {
		t.Fatalf("totals not restored: records=%d sealed bytes=%d", log.unsealedRecords, log.sealedBytes)
	}

	log.record(grant, aRecord("api.github.com"))
	tick()
	if len(shipper.posts()) != 1 {
		t.Fatal("the proxy kept sending while logging was switched off")
	}
	if spool.ring.len() != 0 {
		t.Fatal("a record made with the old key was kept while logging was switched off")
	}
}

func TestRequestsMadeWhileOffAreNotReportedAsTooManyAtOnce(t *testing.T) {
	warnings := captureDropWarnings(t)
	shipper := &fakeShipper{postResults: []scriptedResult{{err: apiErr(400, sessionLogDisabledName)}}}
	log, advance, tick := newTestLog(shipper)
	grant := testGrant("s1")

	log.record(grant, aRecord("api.github.com"))
	tick()
	for i := 0; i < 5; i++ {
		log.record(grant, aRecord("api.github.com"))
	}

	advance(sessionLogIdleClose + time.Minute)
	log.flush(context.Background(), flushTick)
	if _, ok := log.spools["s1"]; ok {
		t.Fatal("the idle spool was not forgotten, so this test proves nothing")
	}
	if got := warnings(); len(got) != 0 {
		t.Fatalf("requests made while logging was off were reported as dropped under load: %v", got)
	}
}

func TestAKeyIssuedAfterTheSwitchOffResumesRecordingAtOnce(t *testing.T) {
	shipper := &fakeShipper{postResults: []scriptedResult{{err: apiErr(400, sessionLogDisabledName)}}}
	log, _, tick := newTestLog(shipper)

	log.record(testGrant("s1"), aRecord("api.github.com"))
	tick()

	log.record(testGrant("s1"), aRecord("api.github.com"))
	if log.hold.off {
		t.Fatal("a key issued after the refusal did not end the switch-off")
	}
	tick()

	posts := shipper.posts()
	if len(posts) != 2 || len(shipper.puts()) != 1 {
		t.Fatalf("posts=%d uploads=%d, expected the new record to ship", len(posts), len(shipper.puts()))
	}
}

func TestARefusalRacingANewKeyDropsNothing(t *testing.T) {
	shipper := &fakeShipper{postResults: []scriptedResult{{err: apiErr(400, sessionLogDisabledName)}}}
	log, _, _ := newTestLog(shipper)
	grant := testGrant("s1")

	log.record(grant, aRecord("api.github.com"))
	log.switchOff(sessionLogGrantsIssued.Load()-1, apiErr(400, sessionLogDisabledName))

	if log.hold.off || log.spools["s1"].ring.len() != 1 {
		t.Fatal("a refusal sent before a newer key was issued still dropped what was held")
	}
}

func TestAPoisonChunkIsDroppedAndTheRestShip(t *testing.T) {
	shipper := &fakeShipper{postResults: []scriptedResult{{err: apiErr(http.StatusUnprocessableEntity, "")}}}
	log, _, tick := newTestLog(shipper)

	log.record(testGrant("s1"), aRecord("api.github.com"))
	tick()

	if len(log.spools["s1"].pending) != 0 {
		t.Fatal("a chunk the server called malformed was kept; it would block the spool behind it")
	}

	log.record(testGrant("s1"), aRecord("api.github.com"))
	tick()
	if len(shipper.puts()) != 1 {
		t.Fatalf("the next chunk did not ship after a poison one, %d uploads", len(shipper.puts()))
	}
}

func TestAClockSkewRefusalIsDroppedAndLoggedOnce(t *testing.T) {
	skew := scriptedResult{err: apiErr(http.StatusBadRequest, sessionLogClockSkewName)}
	shipper := &fakeShipper{postResults: []scriptedResult{skew, skew}}
	log, _, tick := newTestLog(shipper)

	log.record(testGrant("s1"), aRecord("api.github.com"))
	tick()
	if len(log.spools["s1"].pending) != 0 {
		t.Fatal("a chunk refused for clock skew was kept")
	}
	if !log.clockSkewReported {
		t.Fatal("the first clock skew refusal was not reported")
	}

	log.record(testGrant("s1"), aRecord("api.github.com"))
	tick()
	log.record(testGrant("s1"), aRecord("api.github.com"))
	tick()

	posts := shipper.posts()
	if len(posts) != 3 {
		t.Fatalf("posts were %+v, expected all three chunks to be sent", posts)
	}
	if log.clockSkewReported {
		t.Fatal("an accepted chunk did not end the clock skew episode")
	}
}

func TestAFlushTooBigForOneChunkIsSplitBySize(t *testing.T) {
	shipper := &fakeShipper{postDefault: scriptedResult{err: errors.New("infisical unreachable")}}
	log, _, tick := newTestLog(shipper)
	grant := testGrant("s1")

	for i := 0; i < sessionLogFlushRecords; i++ {
		rec := aRecord("api.github.com")
		rec.Path = truncatePath("/" + strings.Repeat("&", maxLoggedPathLen))
		log.record(grant, rec)
	}
	tick()

	const overhead = sessionLogIVBytes + 16
	pending := log.spools["s1"].pending
	if len(pending) < 2 {
		t.Fatalf("a ~12 MB flush sealed into %d chunk(s); it must be split", len(pending))
	}
	block, _ := aes.NewCipher(grant.key)
	gcm, _ := cipher.NewGCM(block)
	var next uint64
	for i, chunk := range pending {
		if chunk.meta.CiphertextBytes-overhead > sessionLogMaxChunkPlaintext {
			t.Fatalf("chunk %d holds %d bytes of plaintext, over %d", i, chunk.meta.CiphertextBytes-overhead, sessionLogMaxChunkPlaintext)
		}
		iv, sealed := chunk.ciphertext[:sessionLogIVBytes], chunk.ciphertext[sessionLogIVBytes:]
		plaintext, err := gcm.Open(nil, iv, sealed, buildSessionLogAAD("s1", chunk.meta.ChunkID))
		if err != nil {
			t.Fatalf("chunk %d does not open: %v", i, err)
		}
		var records []sessionLogRecord
		if err := json.Unmarshal(plaintext, &records); err != nil {
			t.Fatalf("chunk %d is not a record list: %v", i, err)
		}
		for _, rec := range records {
			if rec.Seq != next {
				t.Fatalf("chunk %d has seq %d where %d was next; a record was lost, repeated or reordered", i, rec.Seq, next)
			}
			next++
		}
	}
	if next != sessionLogFlushRecords {
		t.Fatalf("the chunks hold %d records, expected %d", next, sessionLogFlushRecords)
	}
}

func TestARateLimitIsRetriedRatherThanTreatedAsPoison(t *testing.T) {
	shipper := &fakeShipper{postResults: []scriptedResult{{err: apiErr(http.StatusTooManyRequests, "")}}}
	log, _, tick := newTestLog(shipper)

	log.record(testGrant("s1"), aRecord("api.github.com"))
	tick()

	if len(log.spools["s1"].pending) != 1 {
		t.Fatal("a 429 discarded the chunk; it means later, not never")
	}

	tick()
	if len(shipper.puts()) != 1 {
		t.Fatal("the chunk did not ship on the retry")
	}
}

func TestThePendingCapEvictsTheOldest(t *testing.T) {
	shipper := &fakeShipper{postDefault: scriptedResult{err: errors.New("infisical unreachable")}}
	log, _, tick := newTestLog(shipper)
	grant := testGrant("s1")

	for i := 0; i < sessionLogPendingChunks+3; i++ {
		log.record(grant, aRecord("api.github.com"))
		tick()
	}

	spool := log.spools["s1"]
	if len(spool.pending) > sessionLogPendingChunks {
		t.Fatalf("pending holds %d chunks, the cap is %d", len(spool.pending), sessionLogPendingChunks)
	}
}

func TestTheByteCapEvictsTheOldestChunkOnTheProxy(t *testing.T) {
	log, _, _ := newTestLog(&fakeShipper{})

	blob := make([]byte, 12<<20)
	add := func(sessionID string, order uint64) *sessionLogSpool {
		spool, ok := log.spools[sessionID]
		if !ok {
			spool = newSessionLogSpool(testGrant(sessionID), log.now())
			log.spools[sessionID] = spool
		}
		spool.pending = append(spool.pending, &sealedChunk{
			meta:       api.CreateAgentVaultSessionLogChunkRequest{ChunkID: fmt.Sprintf("c%d", order)},
			ciphertext: blob,
			records:    100,
			sealOrder:  order,
		})
		log.sealedBytes += len(blob)
		return spool
	}

	log.mu.Lock()
	add("oldest", 0)
	add("second", 1)
	var newest *sessionLogSpool
	for i := 2; i < 7; i++ {
		newest = add(fmt.Sprintf("s%d", i), uint64(i))
	}
	log.enforcePendingCapsLocked(newest)
	log.mu.Unlock()

	if log.sealedBytes > sessionLogTotalSealedBytes {
		t.Fatalf("the proxy holds %d sealed bytes, past the %d cap", log.sealedBytes, sessionLogTotalSealedBytes)
	}
	if got := len(log.spools["oldest"].pending) + len(log.spools["second"].pending); got != 0 {
		t.Fatalf("the two oldest chunks were not evicted, %d remain", got)
	}
	for i := 2; i < 7; i++ {
		if len(log.spools[fmt.Sprintf("s%d", i)].pending) != 1 {
			t.Fatalf("s%d lost its chunk; only the oldest should go", i)
		}
	}
}

func TestTheTickBreakerStopsHammeringADeadBucket(t *testing.T) {
	shipper := &fakeShipper{putDefault: errors.New("i/o timeout")}
	log, _, tick := newTestLog(shipper)

	sessions := 2*sessionLogShipParallelism + 1
	for i := 0; i < sessions; i++ {
		log.record(testGrant(fmt.Sprintf("s%d", i)), aRecord("api.github.com"))
	}
	tick()

	// One round goes out at once; the breaker has to stop the rounds after it.
	if got := len(shipper.puts()); got != sessionLogShipParallelism {
		t.Fatalf("%d uploads were attempted in one tick, want one round of %d", got, sessionLogShipParallelism)
	}
	if got := len(shipper.posts()); got != sessionLogShipParallelism {
		t.Fatalf("%d upload links were requested for objects that could not be uploaded, want one round of %d", got, sessionLogShipParallelism)
	}
	for i := 0; i < sessions; i++ {
		if len(log.spools[fmt.Sprintf("s%d", i)].pending) == 0 {
			t.Fatalf("spool s%d sealed nothing during the outage", i)
		}
	}
}

func TestReachingTheSliceSizeWakesTheLoopOnce(t *testing.T) {
	log, _, _ := newTestLog(&fakeShipper{})
	grant := testGrant("s1")

	for i := 0; i < sessionLogFlushRecords*2; i++ {
		log.record(grant, aRecord("api.github.com"))
	}

	if len(log.wake) != 1 {
		t.Fatalf("the wake channel holds %d, expected exactly one pending wake-up", len(log.wake))
	}
}

func TestAnIdleSpoolIsForgotten(t *testing.T) {
	shipper := &fakeShipper{}
	log, advance, tick := newTestLog(shipper)

	log.record(testGrant("s1"), aRecord("api.github.com"))
	tick()

	advance(sessionLogIdleClose + time.Minute)
	log.flush(context.Background(), flushTick)

	if _, ok := log.spools["s1"]; ok {
		t.Fatal("an idle spool was kept; a long-lived proxy would grow without bound")
	}
}

func TestIdleCloseOutlastsTheSessionCacheTTL(t *testing.T) {
	if sessionLogIdleClose <= sessionInactiveTTL {
		t.Fatalf("idle close (%s) must outlast the session cache TTL (%s)", sessionLogIdleClose, sessionInactiveTTL)
	}
}

func TestCloseFlushesAndThenStopsRecording(t *testing.T) {
	shipper := &fakeShipper{}
	log, _, _ := newTestLog(shipper)
	grant := testGrant("s1")

	log.record(grant, aRecord("api.github.com"))
	log.close(context.Background())

	if len(shipper.puts()) != 1 {
		t.Fatalf("shutdown shipped %d chunks, expected the buffered one", len(shipper.puts()))
	}
	if !shipper.posts()[0].final {
		t.Fatal("the shutdown flush did not use the short-deadline client")
	}

	log.record(grant, aRecord("api.github.com"))
	log.flush(context.Background(), flushFinal)
	if len(shipper.puts()) != 1 {
		t.Fatal("a record was accepted after close")
	}
}

func TestCloseWritesARowStillWaitingOnItsBodyAsCutShort(t *testing.T) {
	shipper := &fakeShipper{}
	log, _, _ := newTestLog(shipper)
	cut := &llmDetail{Provider: "anthropic", Streamed: true, UnknownReason: llmUnknownIncomplete}

	held := log.holdForBody(testGrant("s1"), aRecord("api.anthropic.com"), cut)
	log.close(context.Background())
	log.releaseHeld(held, &llmDetail{Provider: "anthropic", Calls: []llmCall{{Model: "late", InputTokens: 1}}})

	uploads := shipper.uploadedRecords(t)
	if len(uploads) != 1 || len(uploads[0]) != 1 {
		t.Fatalf("shutdown shipped %v, want the one held row", uploads)
	}
	if got := uploads[0][0].LLM; got == nil || got.UnknownReason != llmUnknownIncomplete || len(got.Calls) != 0 {
		t.Fatalf("the held row shipped as %+v, want it cut short as incomplete", got)
	}
}

func TestARowReleasedBeforeCloseIsWrittenOnceWithItsUsage(t *testing.T) {
	shipper := &fakeShipper{}
	log, _, _ := newTestLog(shipper)
	usage := &llmDetail{Provider: "openai", Calls: []llmCall{{Model: "gpt-5.4", InputTokens: 3, OutputTokens: 4}}}

	held := log.holdForBody(testGrant("s1"), aRecord("api.openai.com"), &llmDetail{Provider: "openai", UnknownReason: llmUnknownIncomplete})
	log.releaseHeld(held, usage)
	log.releaseHeld(held, &llmDetail{Provider: "openai", UnknownReason: llmUnknownUnrecognized})
	log.close(context.Background())

	uploads := shipper.uploadedRecords(t)
	if len(uploads) != 1 || len(uploads[0]) != 1 {
		t.Fatalf("shipped %v, want the released row once", uploads)
	}
	if got := uploads[0][0].LLM; got == nil || len(got.Calls) != 1 || got.Calls[0].Model != "gpt-5.4" {
		t.Fatalf("the released row shipped as %+v, want its usage", got)
	}
}

func TestNoHeldRowIsLostWhenItsBodyFinishesDuringClose(t *testing.T) {
	for round := 0; round < 50; round++ {
		shipper := &fakeShipper{}
		log, _, _ := newTestLog(shipper)
		const rows = 20
		held := make([]*heldSessionLogRecord, rows)
		for i := range held {
			held[i] = log.holdForBody(testGrant("s1"), aRecord("api.anthropic.com"), &llmDetail{Provider: "anthropic", UnknownReason: llmUnknownIncomplete})
		}

		var wg sync.WaitGroup
		for _, h := range held {
			wg.Add(1)
			go func() {
				defer wg.Done()
				log.releaseHeld(h, &llmDetail{Provider: "anthropic", Calls: []llmCall{{Model: "m", InputTokens: 1}}})
			}()
		}
		log.close(context.Background())
		wg.Wait()

		shipped := 0
		for _, upload := range shipper.uploadedRecords(t) {
			shipped += len(upload)
		}
		if shipped != rows {
			t.Fatalf("round %d shipped %d rows, want all %d, each written by its release or by close", round, shipped, rows)
		}
	}
}

func TestABlockedHostIsStillRecorded(t *testing.T) {
	shipper := &fakeShipper{}
	log, _, _ := newTestLog(shipper)

	log.record(testGrant("s1"), sessionLogRecord{
		Method: "POST", Host: "evil.example", Port: "443", Path: "/collect", Status: 403, Decision: decisionBlocked,
	})
	log.flush(context.Background(), flushFinal)

	if len(shipper.puts()) != 1 {
		t.Fatal("a blocked request was not recorded")
	}
	spool := log.spools["s1"]
	if spool == nil {
		t.Fatal("no spool was created for a blocked request")
	}
}

func TestOneSpoolPerSession(t *testing.T) {
	log, _, _ := newTestLog(&fakeShipper{})

	log.record(testGrant("s1"), aRecord("api.github.com"))
	log.record(testGrant("s2"), aRecord("api.github.com"))
	log.record(testGrant("s1"), aRecord("api.anthropic.com"))

	if len(log.spools) != 2 {
		t.Fatalf("%d spools for two sessions", len(log.spools))
	}
	if log.spools["s1"].ring.len() != 2 {
		t.Fatalf("session one holds %d records, expected 2", log.spools["s1"].ring.len())
	}
}

func TestEveryRecordCarriesTheProxyAndATimestamp(t *testing.T) {
	log, _, _ := newTestLog(&fakeShipper{})
	log.record(testGrant("s1"), aRecord("api.github.com"))

	got := log.spools["s1"].ring.drain(1)[0]
	if got.ProxyID != "proxy-1" {
		t.Fatalf("record names proxy %q", got.ProxyID)
	}
	if _, err := time.Parse(time.RFC3339Nano, got.Ts); err != nil {
		t.Fatalf("timestamp %q is not RFC3339Nano: %v", got.Ts, err)
	}
	if got.Seq != 0 {
		t.Fatalf("the first record has seq %d, expected 0", got.Seq)
	}
}

func TestRecordsLostToASealFailureAreNotShipped(t *testing.T) {
	shipper := &fakeShipper{}
	log, _, tick := newTestLog(shipper)

	grant := &sessionLogGrant{sessionID: "s1", key: make([]byte, 7)}
	for i := 0; i < 3; i++ {
		log.record(grant, aRecord("api.github.com"))
	}
	tick()

	spool := log.spools["s1"]
	if spool == nil {
		t.Fatal("the spool disappeared")
	}
	if spool.ring.len() != 0 || len(spool.pending) != 0 {
		t.Fatalf("records that failed to seal were kept (ring %d, pending %d)", spool.ring.len(), len(spool.pending))
	}
	if len(shipper.posts()) != 0 {
		t.Fatal("a chunk was shipped despite the seal failing")
	}
}

func TestAnUnreachableControlPlaneStopsTheTickAfterOneTimeout(t *testing.T) {
	shipper := &fakeShipper{postDefault: scriptedResult{err: errors.New("i/o timeout")}}
	log, _, tick := newTestLog(shipper)

	sessions := 2*sessionLogShipParallelism + 1
	for i := 0; i < sessions; i++ {
		log.record(testGrant(fmt.Sprintf("s%d", i)), aRecord("api.github.com"))
	}
	tick()

	if got := len(shipper.posts()); got != sessionLogShipParallelism {
		t.Fatalf("%d chunk POSTs were attempted in one tick, want one round of %d", got, sessionLogShipParallelism)
	}
	for i := 0; i < sessions; i++ {
		if len(log.spools[fmt.Sprintf("s%d", i)].pending) == 0 {
			t.Fatalf("spool s%d sealed nothing during the outage", i)
		}
	}
}

func TestShutdownPastItsBudgetStartsNoNewChunk(t *testing.T) {
	shipper := &fakeShipper{}
	log, _, _ := newTestLog(shipper)

	log.record(testGrant("s1"), aRecord("api.github.com"))
	spent, cancel := context.WithCancel(context.Background())
	cancel()
	log.close(spent)

	if len(shipper.posts()) != 0 {
		t.Fatal("an upload link was requested after the shutdown budget ran out, for a chunk that can never be uploaded")
	}
}

type slowPutShipper struct {
	*fakeShipper
	advance func(time.Duration)
}

func (s *slowPutShipper) putObject(ctx context.Context, url string, ciphertext []byte) error {
	s.advance(2 * time.Second)
	return s.fakeShipper.putObject(ctx, url, ciphertext)
}

func TestEverySessionShipsOnEveryTickWhileEarlierOnesTakeTimeToUpload(t *testing.T) {
	shipper := &slowPutShipper{fakeShipper: &fakeShipper{}}
	log, advance, _ := newTestLog(shipper)
	shipper.advance = advance

	tickAt := log.now()
	for i := 1; i <= 3; i++ {
		log.record(testGrant("s1"), aRecord("api.github.com"))
		log.record(testGrant("s2"), aRecord("api.github.com"))
		tickAt = tickAt.Add(sessionLogFlushInterval)
		advance(tickAt.Sub(log.now()))
		log.flush(context.Background(), flushTick)

		if got := len(shipper.puts()); got != 2*i {
			t.Fatalf("after tick %d there were %d uploads; every session should ship on every tick", i, got)
		}
	}
}

func TestASessionShipsAtATickThatLandsJustShortOfAMinute(t *testing.T) {
	shipper := &fakeShipper{}
	log, advance, tick := newTestLog(shipper)

	log.record(testGrant("s1"), aRecord("api.github.com"))
	tick()
	log.record(testGrant("s1"), aRecord("api.github.com"))
	advance(sessionLogFlushInterval - 10*time.Millisecond)
	log.flush(context.Background(), flushTick)

	if got := len(shipper.puts()); got != 2 {
		t.Fatalf("there were %d uploads; a tick a few milliseconds early skipped the session", got)
	}
}

func TestASessionDoesNotShipAgainHalfwayToTheNextTick(t *testing.T) {
	shipper := &fakeShipper{}
	log, advance, tick := newTestLog(shipper)

	log.record(testGrant("s1"), aRecord("api.github.com"))
	tick()
	log.record(testGrant("s1"), aRecord("api.github.com"))
	advance(sessionLogFlushInterval / 2)
	log.flush(context.Background(), flushTick)

	if got := len(shipper.puts()); got != 1 {
		t.Fatalf("there were %d uploads; a session shipped twice within one interval", got)
	}
}

func TestEveryWayAChunkLeavesReleasesWhatItHeld(t *testing.T) {
	for _, outcome := range []struct {
		name string
		post scriptedResult
	}{
		{"uploaded", scriptedResult{}},
		{"refused as bad", scriptedResult{err: apiErr(http.StatusUnprocessableEntity, "")}},
		{"session gone", scriptedResult{err: apiErr(http.StatusNotFound, infisicalNotFoundName)}},
	} {
		shipper := &fakeShipper{postResults: []scriptedResult{outcome.post}}
		log, _, tick := newTestLog(shipper)

		log.record(testGrant("s1"), aRecord("api.github.com"))
		tick()

		if log.unsealedRecords != 0 || log.sealedBytes != 0 {
			t.Fatalf("%s: the proxy still counts %d records and %d sealed bytes; the pending cap would fill and stop recording",
				outcome.name, log.unsealedRecords, log.sealedBytes)
		}
	}
}

func TestServerErrorsAreRetriedAndBadChunksAreDropped(t *testing.T) {
	for _, tc := range []struct {
		status int
		kept   bool
	}{
		{http.StatusInternalServerError, true},
		{http.StatusBadGateway, true},
		{http.StatusServiceUnavailable, true},
		{http.StatusTooManyRequests, true},
		{http.StatusRequestTimeout, true},
		{http.StatusNotFound, true},
		{http.StatusUnauthorized, true},
		{http.StatusUnprocessableEntity, false},
		{http.StatusConflict, false},
	} {
		shipper := &fakeShipper{postResults: []scriptedResult{{err: apiErr(tc.status, "")}}}
		log, _, tick := newTestLog(shipper)

		log.record(testGrant("s1"), aRecord("api.github.com"))
		tick()

		spool := log.spools["s1"]
		if tc.kept {
			if len(spool.pending) != 1 || !log.hold.infisicalDown {
				t.Fatalf("%d: the chunk was not kept for a retry (pending %d, infisicalDown %v)", tc.status, len(spool.pending), log.hold.infisicalDown)
			}
			continue
		}
		if len(spool.pending) != 0 {
			t.Fatalf("%d: a refused chunk was not dropped (pending %d)", tc.status, len(spool.pending))
		}
	}
}

func TestAFlushShipsInSlicesOfAtMostAThousandRecords(t *testing.T) {
	shipper := &fakeShipper{}
	log, _, _ := newTestLog(shipper)

	for i := 0; i < 2500; i++ {
		log.record(testGrant("s1"), aRecord("api.github.com"))
	}
	log.flush(context.Background(), flushFinal)

	counts := shipper.uploadedRecordCounts(t)
	if len(counts) != 3 {
		t.Fatalf("2500 records shipped as %d chunks, expected 3", len(counts))
	}
	total := 0
	for _, records := range counts {
		if records > sessionLogFlushRecords {
			t.Fatalf("a chunk carried %d records, more than %d", records, sessionLogFlushRecords)
		}
		total += records
	}
	if total != 2500 {
		t.Fatalf("the chunks carried %d records, expected 2500", total)
	}
}

type blockingShipper struct {
	fakeShipper
	entered chan struct{}
	release chan struct{}
	again   chan struct{}
	once    sync.Once
	posted  int
}

func (b *blockingShipper) createChunk(ctx context.Context, final bool, sessionID string, req api.CreateAgentVaultSessionLogChunkRequest) (api.CreateAgentVaultSessionLogChunkResponse, error) {
	b.mu.Lock()
	b.posted++
	first := b.posted == 1
	b.mu.Unlock()
	if first {
		close(b.entered)
		<-b.release
	} else {
		b.once.Do(func() { close(b.again) })
	}
	return b.fakeShipper.createChunk(ctx, final, sessionID, req)
}

func TestShutdownWaitsForAFlushInProgressSoNoChunkShipsTwice(t *testing.T) {
	shipper := &blockingShipper{entered: make(chan struct{}), release: make(chan struct{}), again: make(chan struct{})}
	log, advance, _ := newTestLog(shipper)

	log.record(testGrant("s1"), aRecord("api.github.com"))
	advance(sessionLogFlushInterval)

	tickDone := make(chan struct{})
	go func() {
		defer close(tickDone)
		log.flush(context.Background(), flushTick)
	}()
	<-shipper.entered

	closeDone := make(chan struct{})
	go func() {
		defer close(closeDone)
		log.close(context.Background())
	}()

	select {
	case <-shipper.again:
		close(shipper.release)
		t.Fatal("shutdown posted a chunk while the run loop was still shipping it")
	case <-time.After(200 * time.Millisecond):
	}

	close(shipper.release)
	<-tickDone
	<-closeDone

	seen := map[string]int{}
	for _, post := range shipper.posts() {
		seen[post.chunkID]++
	}
	for chunkID, n := range seen {
		if n != 1 {
			t.Fatalf("chunk %s was posted %d times", chunkID, n)
		}
	}
	if len(seen) != 1 || len(shipper.puts()) != 1 {
		t.Fatalf("one record shipped as %d chunks and %d uploads, expected 1 of each", len(seen), len(shipper.puts()))
	}
}

func TestAChunkEndsAtItsLatestRecordWhenTheClockSteps(t *testing.T) {
	log, advance, _ := newTestLog(&fakeShipper{})
	grant := testGrant("s1")

	// The latest record is neither the first nor the last one.
	log.record(grant, aRecord("api.github.com"))
	advance(100 * time.Millisecond)
	log.record(grant, aRecord("api.github.com"))
	advance(-50 * time.Millisecond)
	log.record(grant, aRecord("api.github.com"))

	spool := log.spools["s1"]
	chunk, err := spool.sealSlice(spool.ring.drain(3), []byte("[]"))
	if err != nil {
		t.Fatal(err)
	}
	if chunk.meta.EndedAt != "2026-09-16T10:00:00.1Z" {
		t.Fatalf("the chunk ends at %s, expected the latest record", chunk.meta.EndedAt)
	}
}

func TestAChunkIDCarriesTheTimeOfItsLatestRecord(t *testing.T) {
	log, advance, _ := newTestLog(&fakeShipper{})
	grant := testGrant("s1")

	log.record(grant, aRecord("api.github.com"))
	advance(90 * time.Second)
	log.record(grant, aRecord("api.github.com"))
	advance(-time.Minute)
	log.record(grant, aRecord("api.github.com"))

	spool := log.spools["s1"]
	chunk, err := spool.sealSlice(spool.ring.drain(3), []byte("[]"))
	if err != nil {
		t.Fatal(err)
	}
	latest := time.Date(2026, 9, 16, 10, 1, 30, 0, time.UTC)
	endedAt, err := time.Parse(time.RFC3339Nano, chunk.meta.EndedAt)
	if err != nil {
		t.Fatal(err)
	}
	if !endedAt.Equal(latest) {
		t.Fatalf("the chunk ends at %s, expected its latest record at %s", endedAt, latest)
	}
	sec, nsec := uuid.MustParse(chunk.meta.ChunkID).Time().UnixTime()
	if idAt := time.Unix(sec, nsec); idAt.UnixMilli() != latest.UnixMilli() {
		t.Fatalf("the chunk id carries %s, expected its latest record at %s", idAt.UTC(), latest)
	}
}

func recordsAt(times ...time.Time) []sessionLogRecord {
	records := make([]sessionLogRecord, len(times))
	for i, at := range times {
		records[i] = aRecord("api.github.com")
		records[i].at = at
		records[i].Ts = at.Format(time.RFC3339Nano)
	}
	return records
}

func TestABatchIsSplitSoNoChunkSpansMoreThanTenMinutes(t *testing.T) {
	base := time.Date(2026, 9, 16, 20, 50, 33, 0, time.UTC)

	// A laptop that slept between two requests.
	groups, err := packSessionLogRecords(recordsAt(base, base.Add(12*time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 {
		t.Fatalf("records 12 minutes apart packed into %d chunk(s), expected 2", len(groups))
	}

	groups, err = packSessionLogRecords(recordsAt(base, base.Add(sessionLogMaxChunkSpan), base.Add(30*time.Second)))
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 {
		t.Fatalf("records exactly the span apart packed into %d chunks, expected 1", len(groups))
	}

	groups, err = packSessionLogRecords(recordsAt(base, base.Add(sessionLogMaxChunkSpan+time.Millisecond)))
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 {
		t.Fatalf("records a millisecond over the span apart packed into %d chunk(s), expected 2", len(groups))
	}

	// A clock that stepped back: the span is measured from the earliest record, not the first.
	groups, err = packSessionLogRecords(recordsAt(base, base.Add(-6*time.Minute), base.Add(5*time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 || len(groups[1].records) != 1 {
		t.Fatalf("a record 11 minutes after the earliest one was packed with it")
	}

	// The same step the other way: a record before the earliest one also widens the span.
	groups, err = packSessionLogRecords(recordsAt(base, base.Add(5*time.Minute), base.Add(-6*time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 || len(groups[1].records) != 1 {
		t.Fatalf("a record 11 minutes before the latest one was packed with it")
	}

	// The span starts over with the first record of each new chunk.
	groups, err = packSessionLogRecords(recordsAt(base, base.Add(12*time.Minute), base.Add(12*time.Minute+time.Second), base.Add(12*time.Minute+2*time.Second)))
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 || len(groups[1].records) != 3 {
		t.Fatalf("records seconds apart after a span cut packed into %d chunks, expected 2", len(groups))
	}
}

func TestASizeCutAndASpanCutCanHappenInOneBatch(t *testing.T) {
	base := time.Date(2026, 9, 16, 20, 50, 33, 0, time.UTC)
	times := make([]time.Time, sessionLogFlushRecords)
	for i := range times {
		times[i] = base
	}
	times[len(times)-1] = base.Add(11 * time.Minute)
	records := recordsAt(times...)
	for i := range records {
		records[i].Path = truncatePath("/" + strings.Repeat("&", maxLoggedPathLen))
	}

	groups, err := packSessionLogRecords(records)
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) < 3 {
		t.Fatalf("a ~12 MB batch with one late record packed into %d chunks, expected at least 3", len(groups))
	}
	total := 0
	for i, group := range groups {
		if len(group.plaintext) > sessionLogMaxChunkPlaintext {
			t.Fatalf("chunk %d holds %d bytes, over %d", i, len(group.plaintext), sessionLogMaxChunkPlaintext)
		}
		if !spansAtMost(group.records, sessionLogMaxChunkSpan) {
			t.Fatalf("chunk %d spans more than %s", i, sessionLogMaxChunkSpan)
		}
		total += len(group.records)
	}
	if last := groups[len(groups)-1]; len(last.records) != 1 || !last.records[0].at.Equal(times[len(times)-1]) {
		t.Fatal("the late record did not get a chunk of its own")
	}
	if total != len(records) {
		t.Fatalf("the chunks hold %d records, expected %d", total, len(records))
	}
}

func TestABatchTooBigForOneChunkKeepsARecordExactlyTheSpanAwayInItsChunk(t *testing.T) {
	base := time.Date(2026, 9, 16, 20, 50, 33, 0, time.UTC)
	times := make([]time.Time, sessionLogFlushRecords)
	for i := range times {
		times[i] = base
	}
	times[len(times)-1] = base.Add(sessionLogMaxChunkSpan)
	records := recordsAt(times...)
	for i := range records {
		records[i].Path = truncatePath("/" + strings.Repeat("&", maxLoggedPathLen))
	}

	groups, err := packSessionLogRecords(records)
	if err != nil {
		t.Fatal(err)
	}
	if last := groups[len(groups)-1]; len(last.records) == 1 {
		t.Fatal("a record exactly the span after the others was split off; only a longer span splits")
	}
}

func TestAWakeDoesNotResetTheBreakers(t *testing.T) {
	shipper := &fakeShipper{putDefault: errors.New("bucket down")}
	log, _, tick := newTestLog(shipper)

	log.record(testGrant("s1"), aRecord("api.github.com"))
	tick()
	if !log.hold.s3Down {
		t.Fatal("a failed upload did not trip the breaker, so this test proves nothing")
	}
	putsAfterTick := len(shipper.puts())

	for i := 0; i < sessionLogFlushRecords; i++ {
		log.record(testGrant("s1"), aRecord("api.github.com"))
	}
	log.flush(context.Background(), flushWake)

	if !log.hold.s3Down {
		t.Fatal("a wake reset the breaker")
	}
	if got := len(shipper.puts()); got != putsAfterTick {
		t.Fatalf("a wake retried the bucket %d times while it was down", got-putsAfterTick)
	}

	tick()
	if got := len(shipper.puts()); got == putsAfterTick {
		t.Fatal("the next tick did not retry the bucket")
	}
}

func TestAWakeShipsOnlyFullRings(t *testing.T) {
	shipper := &fakeShipper{}
	log, advance, _ := newTestLog(shipper)

	log.record(testGrant("s1"), aRecord("api.github.com"))
	for i := 0; i < sessionLogFlushRecords; i++ {
		log.record(testGrant("s2"), aRecord("api.github.com"))
	}
	advance(sessionLogFlushInterval)
	log.flush(context.Background(), flushWake)

	posts := shipper.posts()
	if len(posts) != 1 || posts[0].sessionID != "s2" {
		t.Fatalf("a wake shipped %d chunks, expected only the full ring of s2", len(posts))
	}
	if got := log.spools["s1"].ring.len(); got != 1 {
		t.Fatalf("s1 holds %d records after the wake, expected it to wait for the tick", got)
	}
}

func TestAPassShipsSessionsInParallel(t *testing.T) {
	shipper := &fakeShipper{delay: 100 * time.Millisecond}
	log, _, tick := newTestLog(shipper)

	for i := 0; i < sessionLogShipParallelism; i++ {
		log.record(testGrant(fmt.Sprintf("s%d", i)), aRecord("api.github.com"))
	}
	started := time.Now()
	tick()
	took := time.Since(started)

	if got := len(shipper.puts()); got != sessionLogShipParallelism {
		t.Fatalf("%d chunks were uploaded, want %d", got, sessionLogShipParallelism)
	}
	// In series this is 16 calls of 100ms; one round is two.
	if took > 800*time.Millisecond {
		t.Fatalf("shipping %d sessions took %s, which is serial; want about one round trip", sessionLogShipParallelism, took)
	}
}

type observingShipper struct {
	*fakeShipper
	onPost func()
}

func (o *observingShipper) createChunk(ctx context.Context, final bool, sessionID string, req api.CreateAgentVaultSessionLogChunkRequest) (api.CreateAgentVaultSessionLogChunkResponse, error) {
	o.onPost()
	return o.fakeShipper.createChunk(ctx, final, sessionID, req)
}

// Sealing every busy session before the first upload could pass the byte cap and evict chunks while the
// bucket is fine, so a healthy pass holds no more than the round it is shipping.
func TestAHealthyPassSealsOnlyTheRoundItShips(t *testing.T) {
	var log *sessionLogRecorder
	var mostQueued int
	shipper := &observingShipper{fakeShipper: &fakeShipper{}, onPost: func() {
		log.mu.Lock()
		defer log.mu.Unlock()
		queued := 0
		for _, spool := range log.spools {
			queued += len(spool.pending)
		}
		mostQueued = max(mostQueued, queued)
	}}
	log, _, tick := newTestLog(shipper)

	sessions := 3 * sessionLogShipParallelism
	for i := 0; i < sessions; i++ {
		grant := testGrant(fmt.Sprintf("s%d", i))
		for j := 0; j < 2*sessionLogFlushRecords; j++ {
			log.record(grant, aRecord("api.github.com"))
		}
	}
	tick()

	if mostQueued > sessionLogShipParallelism {
		t.Fatalf("%d chunks were sealed while a round was shipping, want at most one round of %d", mostQueued, sessionLogShipParallelism)
	}
	if got, want := len(shipper.puts()), 2*sessions; got != want {
		t.Fatalf("%d chunks were uploaded, want %d", got, want)
	}
	for id, spool := range log.spools {
		if spool.heldRecords() != 0 || spool.ring.unreportedDrops != 0 {
			t.Fatalf("spool %s still holds %d records and %d drops after a healthy pass", id, spool.heldRecords(), spool.ring.unreportedDrops)
		}
	}
}

// Resealing whatever arrived since the last round would ship a busy session one request per round, and never end
// the pass while its agent keeps working.
func TestRequestsArrivingDuringAPassWaitForTheNext(t *testing.T) {
	var log *sessionLogRecorder
	grant := testGrant("s1")
	shipper := &observingShipper{fakeShipper: &fakeShipper{}, onPost: func() {
		log.record(grant, aRecord("api.github.com"))
	}}
	log, _, tick := newTestLog(shipper)

	for i := 0; i < 10; i++ {
		log.record(grant, aRecord("api.github.com"))
	}
	tick()

	counts := shipper.uploadedRecordCounts(t)
	if len(counts) != 1 || counts[0] != 10 {
		t.Fatalf("the pass uploaded chunks holding %v records, want one with the 10 it started with", counts)
	}
	if got := log.spools["s1"].ring.len(); got != 1 {
		t.Fatalf("the ring holds %d records, want the 1 that arrived during the upload", got)
	}
}

func TestAWakeShipsWhatArrivedDuringThePassBeforeIt(t *testing.T) {
	var log *sessionLogRecorder
	var once sync.Once
	grant := testGrant("s1")
	shipper := &observingShipper{fakeShipper: &fakeShipper{}, onPost: func() {
		once.Do(func() {
			for i := 0; i < sessionLogFlushRecords; i++ {
				log.record(grant, aRecord("api.github.com"))
			}
		})
	}}
	log, _, tick := newTestLog(shipper)

	for i := 0; i < sessionLogFlushRecords; i++ {
		log.record(grant, aRecord("api.github.com"))
	}
	<-log.wake
	tick()
	if got := len(shipper.puts()); got != 1 {
		t.Fatalf("the tick uploaded %d chunks, want only the one it started with", got)
	}
	if len(log.wake) != 1 {
		t.Fatal("the records that arrived during the upload didn't queue a wake")
	}

	<-log.wake
	log.flush(context.Background(), flushWake)
	if got := len(shipper.puts()); got != 2 {
		t.Fatalf("%d chunks were uploaded after the wake, want 2", got)
	}
	if held := log.spools["s1"].heldRecords(); held != 0 {
		t.Fatalf("the spool still holds %d records after the wake", held)
	}
}

func TestStopWinsOverAReadyWake(t *testing.T) {
	shipper := &fakeShipper{}
	log, _, _ := newTestLog(shipper)
	grant := testGrant("s1")
	for i := 0; i < sessionLogFlushRecords; i++ {
		log.record(grant, aRecord("api.github.com"))
	}

	stop := make(chan struct{})
	close(stop)
	log.run(stop)

	if got := len(shipper.posts()); got != 0 {
		t.Fatalf("a pass started after stop: %d chunks were posted", got)
	}
}

type passBlockingShipper struct {
	fakeShipper
	entered chan struct{}
}

func (b *passBlockingShipper) createChunk(ctx context.Context, final bool, sessionID string, req api.CreateAgentVaultSessionLogChunkRequest) (api.CreateAgentVaultSessionLogChunkResponse, error) {
	if !final {
		close(b.entered)
		<-ctx.Done()
		return api.CreateAgentVaultSessionLogChunkResponse{}, ctx.Err()
	}
	return b.fakeShipper.createChunk(ctx, final, sessionID, req)
}

func TestStopCancelsAPassInFlightSoTheFinalFlushShipsIt(t *testing.T) {
	shipper := &passBlockingShipper{entered: make(chan struct{})}
	log, _, _ := newTestLog(shipper)
	grant := testGrant("s1")
	for i := 0; i < sessionLogFlushRecords; i++ {
		log.record(grant, aRecord("api.github.com"))
	}

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		log.run(stop)
		close(done)
	}()
	<-shipper.entered
	close(stop)

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the pass in flight was not cancelled by stop")
	}

	ctx, cancel := context.WithTimeout(context.Background(), sessionLogCloseTimeout)
	defer cancel()
	log.close(ctx)
	if got := len(shipper.puts()); got != 1 {
		t.Fatalf("the final flush uploaded %d chunks, want the one the cancelled pass left", got)
	}
}

func TestATokenErrorHoldsTheChunk(t *testing.T) {
	shipper := &fakeShipper{postResults: []scriptedResult{{err: apiErr(http.StatusForbidden, sessionLogTokenErrorName)}}}
	log, _, tick := newTestLog(shipper)

	log.record(testGrant("s1"), aRecord("api.github.com"))
	tick()

	spool := log.spools["s1"]
	if len(spool.pending) != 1 {
		t.Fatalf("a TokenError dropped the chunk (pending %d); it should be held until the proxy logs in again", len(spool.pending))
	}
}

// Stalls chosen calls until their context ends, the way a request that never returns does, and slows others.
type stallingShipper struct {
	*fakeShipper
	mu        sync.Mutex
	posts     int
	putsSeen  int
	stallPost func(n int) bool
	stallPut  func(n int) bool
	slowPut   func(n int) time.Duration
}

func (s *stallingShipper) createChunk(ctx context.Context, final bool, sessionID string, req api.CreateAgentVaultSessionLogChunkRequest) (api.CreateAgentVaultSessionLogChunkResponse, error) {
	s.mu.Lock()
	s.posts++
	n := s.posts
	s.mu.Unlock()
	if s.stallPost != nil && s.stallPost(n) {
		<-ctx.Done()
		return api.CreateAgentVaultSessionLogChunkResponse{}, ctx.Err()
	}
	return s.fakeShipper.createChunk(ctx, final, sessionID, req)
}

func (s *stallingShipper) putObject(ctx context.Context, url string, ciphertext []byte) error {
	s.mu.Lock()
	s.putsSeen++
	n := s.putsSeen
	s.mu.Unlock()
	if s.stallPut != nil && s.stallPut(n) {
		<-ctx.Done()
		return ctx.Err()
	}
	if s.slowPut != nil {
		time.Sleep(s.slowPut(n))
	}
	return s.fakeShipper.putObject(ctx, url, ciphertext)
}

// Shipping at shutdown in rounds of eight let one stuck request hold the rest past the close budget.
func TestOneStuckRequestAtShutdownDoesNotHoldBackTheOtherSessions(t *testing.T) {
	const sessions = 60
	cases := []struct {
		name    string
		shipper func() *stallingShipper
	}{
		{"an upload that never returns", func() *stallingShipper {
			return &stallingShipper{fakeShipper: &fakeShipper{}, stallPut: func(n int) bool { return n == 1 }}
		}},
		{"an upload-link request that never returns", func() *stallingShipper {
			return &stallingShipper{fakeShipper: &fakeShipper{}, stallPost: func(n int) bool { return n == 1 }}
		}},
		{"one upload in eight taking a while", func() *stallingShipper {
			return &stallingShipper{fakeShipper: &fakeShipper{}, slowPut: func(n int) time.Duration {
				if n%8 == 0 {
					return 300 * time.Millisecond
				}
				return 0
			}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			shipper := tc.shipper()
			log, _, _ := newTestLog(shipper)
			for i := 0; i < sessions; i++ {
				log.record(testGrant(fmt.Sprintf("s%d", i)), aRecord("api.github.com"))
			}

			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			log.close(ctx)

			held := 0
			for _, spool := range log.spools {
				if spool.heldRecords() > 0 {
					held++
				}
			}
			stuck := 0
			if shipper.stallPut != nil || shipper.stallPost != nil {
				stuck = 1
			}
			if held != stuck {
				t.Fatalf("%d sessions were left unshipped at shutdown, want only the %d with the stuck request", held, stuck)
			}
		})
	}
}

// The real clock, not newTestLog's: its fake times never carry a monotonic reading, so the check would always pass.
// == rather than Equal: Equal ignores the monotonic reading, which pauses while the machine sleeps.
func TestIdleCloseIgnoresTheSleepingClock(t *testing.T) {
	log := newSessionLogRecorder("proxy-1", &fakeShipper{})
	log.record(testGrant("s1"), aRecord("api.github.com"))

	if at := log.spools["s1"].lastRecordAt; at != at.Round(0) {
		t.Fatal("lastRecordAt carries a monotonic reading, so time asleep would not count toward idle close")
	}
}

func TestADrainedRingSlotHoldsNothing(t *testing.T) {
	ring := newSessionLogRing(4)
	for i := 0; i < 3; i++ {
		ring.push(sessionLogRecord{Seq: uint64(i), Native: &nativeDetail{Output: "big output"}})
	}

	ring.drain(2)

	for i, rec := range ring.buf {
		if rec.Seq == 2 {
			continue
		}
		if rec.Native != nil || rec.Seq != 0 {
			t.Fatalf("slot %d still holds a drained record: %+v", i, rec)
		}
	}
}

func TestAHookOutcomeCountsTowardARecordsSize(t *testing.T) {
	rec := sessionLogRecord{Method: "GET", Decision: decisionBlocked}
	without := rec.estimateSize()
	rec.Hook = &hookOutcome{Decision: hookDeny, Reason: strings.Repeat("r", maxHookReason), DeliveryID: "018f3b4e-2a1c-7d10-9b2e-4c5d6e7f8091"}
	if got := rec.estimateSize(); got < without+maxHookReason+36 {
		t.Fatalf("size grew from %d to %d, less than the hook's fields", without, got)
	}
	b, _ := json.Marshal(rec.Hook)
	if string(b) != `{"decision":"deny","reason":"`+strings.Repeat("r", maxHookReason)+`","durationMs":0,"deliveryId":"018f3b4e-2a1c-7d10-9b2e-4c5d6e7f8091"}` {
		t.Fatalf("hook = %s", b)
	}
}
