//go:build !windows

package diagnostics

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLogFileBaseKeepsDistinctNamesApart(t *testing.T) {
	if logFileBase("gw-1") != "gateway-gw-1" {
		t.Fatalf("a safe name should be used as is, got %s", logFileBase("gw-1"))
	}
	if logFileBase("a.b") == logFileBase("a_b") {
		t.Fatal("names that differ only in unsafe characters share a log file")
	}
	long := strings.Repeat("x", 200)
	if base := logFileBase(long); len(base) > len(logFilePrefix)+maxLogFileNameLength {
		t.Fatalf("log file name too long: %d", len(base))
	}
}

func TestPersistToWritesScrubbedLinesIncludingEarlierOnes(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("writes to /var/log as root")
	}
	t.Setenv("HOME", t.TempDir())

	buffer := NewLogBuffer(10)
	_, _ = buffer.Write([]byte(`{"level":"info","message":"before the file"}` + "\n"))
	path, err := buffer.PersistTo("gw", 1)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = buffer.Write([]byte(`{"level":"info","message":"after","token":"` + fakePassword + `"}` + "\n"))
	_, _ = buffer.Write([]byte("not json\n"))

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(content)
	if !strings.Contains(text, "before the file") || !strings.Contains(text, `"message":"after"`) {
		t.Fatalf("missing lines: %s", text)
	}
	if strings.Contains(text, fakePassword) || strings.Contains(text, "not json") {
		t.Fatalf("unscrubbed content in the log file: %s", text)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("log file mode %v, want 0600", info.Mode().Perm())
	}
	dirInfo, _ := os.Stat(filepath.Dir(path))
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("log dir mode %v, want 0700", dirInfo.Mode().Perm())
	}
}

func TestPersistToZeroSizeTurnsTheFileOff(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path, err := NewLogBuffer(10).PersistTo("gw", 0)
	if err != nil || path != "" {
		t.Fatalf("got %q, %v", path, err)
	}
}

func TestFindLogFilesReadsTheRotatedFileFirst(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("reads /var/log as root")
	}
	t.Setenv("HOME", t.TempDir())
	dir := LogDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("gateway-gw.jsonl", "{\"message\":\"new\"}\n")
	write("gateway-gw-2026-12-14T10-00-00.000.jsonl", "{\"message\":\"older\"}\n")
	write("gateway-gw-2026-12-15T10-00-00.000.jsonl", "{\"message\":\"old\"}\n")
	write("gateway-gw-other.jsonl", "{\"message\":\"another gateway\"}\n")

	files, err := FindLogFiles("gw")
	if err != nil {
		t.Fatal(err)
	}
	logs, err := ReadLogFiles(files)
	if err != nil {
		t.Fatal(err)
	}
	if string(logs) != "{\"message\":\"old\"}\n{\"message\":\"new\"}\n" {
		t.Fatalf("unexpected logs: %s", logs)
	}

	var multiple *MultipleLogFilesError
	if _, err := FindLogFiles(""); !errors.As(err, &multiple) {
		t.Fatalf("want MultipleLogFilesError without a name, got %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "gateway-gw-other.jsonl")); err != nil {
		t.Fatal(err)
	}
	if files, err := FindLogFiles(""); err != nil || len(files) != 2 {
		t.Fatalf("want the one gateway's files without a name, got %v, %v", files, err)
	}
	if _, err := FindLogFiles("missing"); !errors.Is(err, ErrNoLogFile) {
		t.Fatalf("want ErrNoLogFile, got %v", err)
	}
}

func TestFindLogFilesIgnoresAWritableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("reads /var/log as root")
	}
	t.Setenv("HOME", t.TempDir())
	dir := LogDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "gateway-gw.jsonl"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := FindLogFiles("gw"); err == nil {
		t.Fatal("a log file in a directory others can write to was trusted")
	}
}

func TestRotatedLogFileIsFound(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("writes to /var/log as root")
	}
	t.Setenv("HOME", t.TempDir())
	buffer := NewLogBuffer(10)
	if _, err := buffer.PersistTo("gw", 1); err != nil {
		t.Fatal(err)
	}
	line := []byte(`{"level":"info","message":"` + strings.Repeat("x", 1000) + `"}` + "\n")
	for i := 0; i < 1500; i++ {
		_, _ = buffer.Write(line)
	}
	files, err := FindLogFiles("gw")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || filepath.Base(files[1]) != "gateway-gw.jsonl" {
		t.Fatalf("want the rotated file then the current one, got %v", files)
	}
}

func TestRecentLogLinesKeepsTheWindowAndTheNewestBytes(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	line := func(at time.Time, message string) string {
		return `{"message":"` + message + `","time":"` + at.Format(time.RFC3339) + `"}`
	}
	raw := strings.Join([]string{
		line(now.Add(-10*24*time.Hour), "too old"),
		"{\"message\":\"untimed after old\"}",
		line(now.Add(-6*24*time.Hour), "recent"),
		"{\"message\":\"untimed after recent\"}",
		line(now.Add(-time.Hour), "newest"),
	}, "\n") + "\n"

	logs, omitted := RecentLogLines([]byte(raw), now.Add(-7*24*time.Hour), 1<<20)
	text := string(logs)
	if omitted != 2 || strings.Contains(text, "old\"") || !strings.Contains(text, "untimed after recent") || !strings.Contains(text, "newest") {
		t.Fatalf("omitted %d, got %s", omitted, text)
	}

	newest := line(now.Add(-time.Hour), "newest")
	logs, omitted = RecentLogLines([]byte(raw), now.Add(-7*24*time.Hour), len(newest)+1)
	if string(logs) != newest+"\n" || omitted != 4 {
		t.Fatalf("size cap: omitted %d, got %s", omitted, logs)
	}
}

func TestSudoSearchesTheCallersTempLogDir(t *testing.T) {
	t.Setenv("SUDO_USER", "")
	t.Setenv("SUDO_UID", "501")
	want := filepath.Join(shortSocketBase, "infisical-501", "logs")
	for _, dir := range logDirsFor(0, rootLogDir) {
		if dir == want {
			return
		}
	}
	t.Fatalf("logDirs under sudo should include %s, got %v", want, logDirsFor(0, rootLogDir))
}

type flakyFile struct {
	bytes.Buffer
	full bool
}

func (f *flakyFile) Write(p []byte) (int, error) {
	if f.full {
		n, _ := f.Buffer.Write(p[:len(p)/2])
		return n, errors.New("no space left on device")
	}
	return f.Buffer.Write(p)
}

func TestLogFileRecoversFromAFailedWrite(t *testing.T) {
	b := NewLogBuffer(20)
	file := &flakyFile{full: true}
	_, _ = b.Write([]byte(`{"message":"before start"}`))
	if err := b.attachFile(file); err == nil || b.FileError() == "" {
		t.Fatal("a log file that can't be written at start should be reported")
	}

	file.full = false
	_, _ = b.Write([]byte(`{"message":"first"}`))
	if b.FileError() != "" {
		t.Fatalf("a successful write should clear the error, got %q", b.FileError())
	}
	file.full = true
	_, _ = b.Write([]byte(`{"message":"lost one"}`))
	_, _ = b.Write([]byte(`{"message":"lost two"}`))
	if b.FileError() == "" {
		t.Fatal("a failed write should be recorded")
	}
	file.full = false
	_, _ = b.Write([]byte(`{"message":"second"}`))
	if b.FileError() != "" {
		t.Fatal("the gateway should write again once the disk has space")
	}

	for _, want := range []string{`{"message":"first"}`, `{"message":"second"}`} {
		if !strings.Contains("\n"+file.String(), "\n"+want+"\n") {
			t.Fatalf("%s should be on a line of its own, got %s", want, file.String())
		}
	}

	live := bytes.Join(b.Lines(), []byte("\n"))
	if got := strings.Count(string(live), "Unable to write the diagnostics log file"); got != 2 {
		t.Fatalf("each outage should be noted once in the live logs, got %d", got)
	}
	merged, _ := MergeLiveLogLines(file.Bytes(), live)
	at := -1
	for _, want := range []string{"before start", "first", "lost one", "lost two", "second"} {
		next := strings.Index(string(merged), `{"message":"`+want+`"}`)
		if next <= at {
			t.Fatalf("%q is missing or out of order in %s", want, merged)
		}
		at = next
	}
}

func TestMergeLiveLogLines(t *testing.T) {
	cases := []struct {
		name, file, live, want string
		added                  int
	}{
		{"nothing missing", "a\nb\nc\n", "b\nc\n", "a\nb\nc\n", 0},
		{"a gap in the middle", "a\nb\ne\n", "b\nc\nd\ne\n", "a\nb\nc\nd\ne\n", 2},
		{"missing before the first shared line", "old\nc\n", "a\nb\nc\n", "old\na\nb\nc\n", 2},
		{"missing at the end", "a\nb\n", "b\nc\n", "a\nb\nc\n", 1},
		{"no shared line", "old\n", "a\nb\n", "old\na\nb\n", 2},
		{"repeated lines", "a\na\nb\n", "a\na\na\nb\n", "a\na\na\nb\n", 1},
		{"an empty file", "", "a\n", "a\n", 1},
		{"no live lines", "a\n", "", "a\n", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, added := MergeLiveLogLines([]byte(tc.file), []byte(tc.live))
			if string(got) != tc.want || added != tc.added {
				t.Fatalf("got %q with %d added, want %q with %d", got, added, tc.want, tc.added)
			}
		})
	}
}

type slowFile struct {
	mu sync.Mutex
	bytes.Buffer
}

func (f *slowFile) Write(p []byte) (int, error) {
	time.Sleep(time.Duration(len(p)%7) * 100 * time.Microsecond)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.Buffer.Write(p)
}

func TestConcurrentWritesAreNotRepeatedByTheMerge(t *testing.T) {
	b := NewLogBuffer(500)
	file := &slowFile{}
	if err := b.attachFile(file); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = fmt.Fprintf(b, `{"message":"%d %s"}`, i, strings.Repeat("x", i%7))
		}()
	}
	wg.Wait()

	live := append(bytes.Join(b.Lines(), []byte("\n")), '\n')
	merged, added := MergeLiveLogLines(file.Bytes(), live)
	if added != 0 || bytes.Count(merged, []byte("\n")) != 200 {
		t.Fatalf("every event is in the file once, but the merge added %d", added)
	}
}
