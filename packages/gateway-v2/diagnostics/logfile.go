package diagnostics

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"gopkg.in/natefinch/lumberjack.v2"
)

const (
	DefaultLogFileMaxSizeMB = 25
	logFilePrefix           = "gateway-"
	logFileSuffix           = ".jsonl"
	rootLogDir              = "/var/log/infisical"
	// lumberjack names a rotated file <base>-<this layout><ext>.
	lumberjackBackupLayout = "2006-01-02T15-04-05.000"
	maxLogFileNameLength   = 64
)

func LogDir() string {
	if os.Geteuid() == 0 && runtime.GOOS != "windows" {
		return rootLogDir
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" && home != "/" {
		return filepath.Join(home, ".infisical", "logs")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("infisical-%d", os.Geteuid()), "logs")
}

func logDirs() []string {
	return logDirsFor(os.Geteuid(), LogDir())
}

func logDirsFor(euid int, ownDir string) []string {
	dirs := []string{ownDir}
	if runtime.GOOS == "windows" {
		return dirs
	}
	if euid != 0 {
		dirs = append(dirs, rootLogDir)
	} else {
		if sudoUser := os.Getenv("SUDO_USER"); sudoUser != "" {
			if u, err := user.Lookup(sudoUser); err == nil && u.HomeDir != "" {
				dirs = append(dirs, filepath.Join(u.HomeDir, ".infisical", "logs"))
			}
		}
		if uid := os.Getenv("SUDO_UID"); uid != "" {
			dirs = append(dirs, filepath.Join(os.TempDir(), "infisical-"+uid, "logs"), filepath.Join(shortSocketBase, "infisical-"+uid, "logs"))
		}
	}
	seen := map[string]bool{}
	unique := dirs[:0]
	for _, dir := range dirs {
		if !seen[dir] {
			seen[dir] = true
			unique = append(unique, dir)
		}
	}
	return unique
}

func logFileBase(gatewayName string) string {
	return logFilePrefix + safeFileName(gatewayName)
}

// Two names that differ only in characters a file name can't hold get different files.
func safeFileName(gatewayName string) string {
	var b strings.Builder
	for _, r := range gatewayName {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	safe := b.String()
	if safe == gatewayName && len(safe) <= maxLogFileNameLength {
		return safe
	}
	sum := sha256.Sum256([]byte(gatewayName))
	if len(safe) > maxLogFileNameLength-17 {
		safe = safe[:maxLogFileNameLength-17]
	}
	return safe + "-" + hex.EncodeToString(sum[:8])
}

func SearchedLogDirs() string {
	return strings.Join(logDirs(), " and ")
}

func LogFilePath(gatewayName string) string {
	return filepath.Join(LogDir(), logFileBase(gatewayName)+logFileSuffix)
}

// Never fails the gateway: without the file, diagnostics only loses the logs of a gateway that has stopped.
func (b *LogBuffer) PersistTo(gatewayName string, maxSizeMB int) (string, error) {
	if maxSizeMB <= 0 {
		return "", nil
	}
	path := LogFilePath(gatewayName)
	if err := makePrivateDir(filepath.Dir(path)); err != nil {
		return "", err
	}
	if err := b.attachFile(&lumberjack.Logger{Filename: path, MaxSize: maxSizeMB, MaxBackups: 1}); err != nil {
		return path, err
	}
	return path, nil
}

// Attaches the file even when this first write fails, so a disk that is full at start only delays it.
func (b *LogBuffer) attachFile(w io.Writer) error {
	b.fileMu.Lock()
	defer b.fileMu.Unlock()

	b.mu.Lock()
	var earlier bytes.Buffer
	for _, line := range b.linesLocked() {
		if scrubbed, ok := ScrubLogLine(line); ok {
			earlier.Write(append(scrubbed, '\n'))
		}
	}
	b.file = w
	b.mu.Unlock()

	_, err := w.Write(earlier.Bytes())
	b.recordFileResult(err)
	return err
}

func (b *LogBuffer) FileError() string {
	if b == nil {
		return ""
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.fileErr
}

var ErrNoLogFile = errors.New("no gateway log file found")

type MultipleLogFilesError struct {
	Dirs []string
}

func (e *MultipleLogFilesError) Error() string {
	return fmt.Sprintf("log files of more than one gateway are in %s", strings.Join(e.Dirs, " and "))
}

// Returns the rotated file, if any, before the current one, so the lines read oldest first.
func FindLogFiles(gatewayName string) ([]string, error) {
	var bases []struct{ dir, base string }
	unreadableDir := ""
	if gatewayName != "" {
		for _, dir := range logDirs() {
			bases = append(bases, struct{ dir, base string }{dir, logFileBase(gatewayName)})
		}
	} else {
		dirsWithLogs := map[string]bool{}
		for _, dir := range logDirs() {
			entries, err := os.ReadDir(dir)
			if err != nil {
				if errors.Is(err, os.ErrPermission) && unreadableDir == "" {
					unreadableDir = dir
				}
				continue
			}
			for _, entry := range entries {
				name := entry.Name()
				if strings.HasPrefix(name, logFilePrefix) && strings.HasSuffix(name, logFileSuffix) && !isBackupName(name) {
					bases = append(bases, struct{ dir, base string }{dir, strings.TrimSuffix(name, logFileSuffix)})
					dirsWithLogs[dir] = true
				}
			}
		}
		if len(bases) > 1 {
			dirs := make([]string, 0, len(dirsWithLogs))
			for dir := range dirsWithLogs {
				dirs = append(dirs, dir)
			}
			sort.Strings(dirs)
			return nil, &MultipleLogFilesError{Dirs: dirs}
		}
	}

	for _, candidate := range bases {
		current := filepath.Join(candidate.dir, candidate.base+logFileSuffix)
		if _, err := os.Stat(current); err != nil {
			if errors.Is(err, os.ErrPermission) && unreadableDir == "" {
				unreadableDir = candidate.dir
			}
			continue
		}
		if !isTrustedLogFile(current) {
			continue
		}
		files := []string{}
		if backup := newestBackup(candidate.dir, candidate.base); backup != "" {
			files = append(files, backup)
		}
		return append(files, current), nil
	}
	if unreadableDir != "" {
		return nil, &UnreadableError{Path: unreadableDir}
	}
	return nil, ErrNoLogFile
}

func isBackupName(name string) bool {
	stem := strings.TrimSuffix(name, logFileSuffix)
	if len(stem) <= len(lumberjackBackupLayout)+1 {
		return false
	}
	suffix := stem[len(stem)-len(lumberjackBackupLayout):]
	_, err := time.Parse(lumberjackBackupLayout, suffix)
	return err == nil && stem[len(stem)-len(lumberjackBackupLayout)-1] == '-'
}

func newestBackup(dir, base string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	newest := ""
	for _, entry := range entries {
		name := entry.Name()
		if len(name) != len(base)+1+len(lumberjackBackupLayout)+len(logFileSuffix) || !strings.HasPrefix(name, base+"-") || !isBackupName(name) {
			continue
		}
		path := filepath.Join(dir, name)
		if isTrustedLogFile(path) && name > newest {
			newest = name
		}
	}
	if newest == "" {
		return ""
	}
	return filepath.Join(dir, newest)
}

func ReadLogFiles(paths []string) ([]byte, error) {
	var out bytes.Buffer
	for _, path := range paths {
		content, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		out.Write(content)
		if len(content) > 0 && content[len(content)-1] != '\n' {
			out.WriteByte('\n')
		}
	}
	return out.Bytes(), nil
}

// Adds the live lines the file is missing, each after the live line it followed. Both inputs hold scrubbed lines, oldest first.
func MergeLiveLogLines(file, live []byte) ([]byte, int) {
	liveLines := splitLogLines(live)
	fileLines := splitLogLines(file)
	inLive := make(map[string]bool, len(liveLines))
	for _, line := range liveLines {
		inLive[string(line)] = true
	}
	positions := map[string][]int{}
	for i, line := range fileLines {
		if inLive[string(line)] {
			positions[string(line)] = append(positions[string(line)], i)
		}
	}

	missing := map[int][][]byte{}
	var beforeFirstMatch [][]byte
	last, added := -1, 0
	for _, line := range liveLines {
		candidates := positions[string(line)]
		for len(candidates) > 0 && candidates[0] <= last {
			candidates = candidates[1:]
		}
		if len(candidates) > 0 {
			if last == -1 && len(beforeFirstMatch) > 0 {
				missing[candidates[0]-1] = beforeFirstMatch
				beforeFirstMatch = nil
			}
			last = candidates[0]
			positions[string(line)] = candidates[1:]
			continue
		}
		added++
		if last == -1 {
			beforeFirstMatch = append(beforeFirstMatch, line)
		} else {
			missing[last] = append(missing[last], line)
		}
	}
	if added == 0 {
		return file, 0
	}

	var out bytes.Buffer
	write := func(lines [][]byte) {
		for _, line := range lines {
			out.Write(line)
			out.WriteByte('\n')
		}
	}
	write(missing[-1])
	for i, line := range fileLines {
		write([][]byte{line})
		write(missing[i])
	}
	write(beforeFirstMatch)
	return out.Bytes(), added
}

func splitLogLines(raw []byte) [][]byte {
	var lines [][]byte
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if len(bytes.TrimSpace(line)) > 0 {
			lines = append(lines, line)
		}
	}
	return lines
}

const (
	BundleLogWindow   = 7 * 24 * time.Hour
	BundleLogMaxBytes = 10 * 1024 * 1024
)

// A line without a readable time stays with the line before it.
func RecentLogLines(raw []byte, since time.Time, maxBytes int) ([]byte, int) {
	var lines [][]byte
	omitted := 0
	keepUntimed := false
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var event struct {
			Time string `json:"time"`
		}
		keep := keepUntimed
		if json.Unmarshal(line, &event) == nil && event.Time != "" {
			if at, err := time.Parse(time.RFC3339, event.Time); err == nil {
				keep = !at.Before(since)
				keepUntimed = keep
			}
		}
		if keep {
			lines = append(lines, line)
		} else {
			omitted++
		}
	}

	size := 0
	start := len(lines)
	for start > 0 && size+len(lines[start-1])+1 <= maxBytes {
		start--
		size += len(lines[start]) + 1
	}
	omitted += start

	out := make([]byte, 0, size)
	for _, line := range lines[start:] {
		out = append(out, line...)
		out = append(out, '\n')
	}
	return out, omitted
}
