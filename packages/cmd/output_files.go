package cmd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Infisical/infisical-merge/packages/util"
)

// Helpers for the files a command writes its output to, shared by Certificate Manager and KMS.

func errUnwritableOutput(flag, path string, err error) *util.CLIError {
	return errInvalidFlag(flag, fmt.Sprintf("%s can't be written: %s. Create any missing directory it goes through, point the link at an existing file, or pass the destination directly", quotedPath(path), util.SanitizeDisplay(pathErrorReason(err))))
}

// checkOutputFile refuses, before anything is sent, a destination that can't be written as a file,
// and an existing file without force.
func checkOutputFile(flag, path string, force bool) *util.CLIError {
	// A missing path ending in a separator, "." or ".." would otherwise be written as a file named
	// after the directory.
	if os.IsPathSeparator(path[len(path)-1]) {
		return errInvalidFlag(flag, fmt.Sprintf("%s ends in a path separator: pass a file path", quotedPath(path)))
	}
	if _, name := splitPath(path); name == "." || name == ".." {
		return errInvalidFlag(flag, fmt.Sprintf("%s ends in %q, which names a directory: pass a file path", quotedPath(path), name))
	}
	// Lstat, so a symlink whose target is missing still counts as an existing name.
	if _, err := os.Lstat(path); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return errInvalidFlag(flag, fmt.Sprintf("%s can't be checked (%s)", quotedPath(path), util.SanitizeDisplay(pathErrorReason(err))))
		}
		// A link to a missing directory, or a ".." after one, would only fail on the write.
		if _, err := missingPathKey(path); err != nil {
			return errUnwritableOutput(flag, path, err)
		}
		return nil
	}
	info, err := os.Stat(path)
	// A dangling link, a link loop or an unreadable target would otherwise only fail on the write,
	// after the request.
	if errors.Is(err, fs.ErrNotExist) {
		return errUnwritableOutput(flag, path, errDanglingLink)
	}
	if err != nil {
		return errUnwritableOutput(flag, path, err)
	}
	if info.IsDir() {
		return errInvalidFlag(flag, fmt.Sprintf("%s is a directory: pass a file path", quotedPath(path)))
	}
	// A pipe or device would block or never end when --force reads it to keep a copy, after the
	// request.
	if !info.Mode().IsRegular() {
		return errInvalidFlag(flag, fmt.Sprintf("%s is a device or pipe, not a regular file: pass the path of a regular file", quotedPath(path)))
	}
	if !force {
		return errOutputFileExists(flag, path)
	}
	return nil
}

func isSeparatorRune(r rune) bool { return r < 128 && os.IsPathSeparator(uint8(r)) }

// splitPath splits off the final name as text: filepath.Dir would apply a ".." before the link in
// front of it, which the OS doesn't.
func splitPath(path string) (dir, name string) {
	i := strings.LastIndexFunc(path, isSeparatorRune)
	if i < 0 {
		return ".", path
	}
	return path[:i+1], path[i+1:]
}

// osPath is path as the OS reads it. Windows applies a ".." and a drive-relative path such as
// C:cert.pem as text before following links, as filepath.Abs does, while splitPath would lose the
// drive and filepath.EvalSymlinks would follow the link before the "..".
func osPath(path string) (string, error) {
	if runtime.GOOS != "windows" {
		return path, nil
	}
	return filepath.Abs(path)
}

// absolutePath is path from the root. On Unix it starts from the working directory with its links
// resolved: os.Getwd can return the shell's PWD through a link, and a ".." after it would then step
// out of the link instead of the directory it leads to.
func absolutePath(path string) (string, error) {
	if runtime.GOOS == "windows" {
		return filepath.Abs(path)
	}
	if filepath.IsAbs(path) {
		return path, nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	if wd, err = filepath.EvalSymlinks(wd); err != nil {
		return "", err
	}
	return wd + string(filepath.Separator) + path, nil
}

// missingPathKey names a destination that doesn't exist yet, for comparing as text: its deepest
// existing directory with links resolved (on Unix; Windows follows its own), then the missing names
// as typed. It refuses a link to a missing target, since creating the directories would fail there
// after the certificate is issued, and a ".." after a missing directory, which it doesn't resolve.
func missingPathKey(path string) (string, error) {
	path, err := absolutePath(path)
	if err != nil {
		return "", err
	}
	volume := filepath.VolumeName(path)
	current := volume
	if rest := path[len(volume):]; rest != "" && isSeparatorRune(rune(rest[0])) {
		current += string(filepath.Separator)
	}
	var missing []string
	for _, part := range strings.FieldsFunc(path[len(volume):], isSeparatorRune) {
		if len(missing) > 0 {
			if part == ".." {
				return "", errors.New(`a ".." in it follows a missing directory`)
			}
			if part != "." {
				missing = append(missing, part)
			}
			continue
		}
		next := part
		if current != "" {
			next = current + part
			if !isSeparatorRune(rune(current[len(current)-1])) {
				next = current + string(filepath.Separator) + part
			}
		}
		if _, err := os.Lstat(next); err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				return "", err
			}
			missing = append(missing, part)
			continue
		}
		if _, err := os.Stat(next); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return "", errors.New("a link in it leads to a missing file or directory")
			}
			return "", err
		}
		current = next
	}
	if runtime.GOOS != "windows" {
		if current, err = filepath.EvalSymlinks(current); err != nil {
			return "", err
		}
	}
	return filepath.Join(append([]string{current}, missing...)...), nil
}

// destinationIdentity is the existing file path names, or a key for comparing a missing one.
func destinationIdentity(path string) (info os.FileInfo, key string, err error) {
	if info, err := os.Stat(path); err == nil || !errors.Is(err, fs.ErrNotExist) {
		return info, "", err
	}
	if _, err := os.Lstat(path); err == nil {
		return nil, "", errDanglingLink
	}
	key, err = missingPathKey(path)
	return nil, key, err
}

var errDanglingLink = errors.New("it is a link whose target doesn't exist")

// sameMissingPath compares missing destinations without letter case on macOS and Windows, whose
// default volumes ignore it.
func sameMissingPath(a, b string) bool {
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func sameOSPath(a, b string) bool {
	a, errA := osPath(a)
	b, errB := osPath(b)
	return errA == nil && errB == nil && a == b
}

// writeNewFile reports whether it created the file, so the caller removes it when the write fails.
func writeNewFile(path, contents string) (bool, error) {
	path, err := osPath(path)
	if err != nil {
		return false, err
	}
	dir, _ := splitPath(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return false, err
	}
	// O_EXCL so a file created since the path was checked, or one an earlier output
	// already created under another spelling, is never overwritten, and a symlink in its final name is
	// never followed.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return false, err
	}
	_, writeErr := file.WriteString(contents)
	return true, errors.Join(writeErr, file.Close())
}

// pathErrorReason is the OS error without the path-bearing fs.PathError or os.LinkError wrapper: a
// rename's paths are resolved ones the user never typed.
func pathErrorReason(err error) string {
	var pathErr *fs.PathError
	var linkErr *os.LinkError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	} else if errors.As(err, &linkErr) {
		err = linkErr.Err
	}
	return err.Error()
}

// forcedTarget is the file a forced write replaces, through every link, so --force updates a linked
// file (such as certbot's live/ links) instead of replacing the link. Its directory exists by now.
func forcedTarget(path string) (string, error) {
	path, err := osPath(path)
	if err != nil {
		return "", err
	}
	// Windows follows the directory links in a path itself, and filepath.EvalSymlinks fails at a
	// junction in the middle of one.
	if runtime.GOOS == "windows" {
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) || err == nil && info.Mode()&os.ModeSymlink == 0 {
			return path, nil
		}
	}
	if target, err := filepath.EvalSymlinks(path); err == nil || !errors.Is(err, fs.ErrNotExist) {
		return target, err
	}
	if _, err := os.Lstat(path); err == nil {
		return "", errDanglingLink
	}
	dir, name := splitPath(path)
	target, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	return filepath.Join(target, name), nil
}

func outputFileError(flag, path string, err error) error {
	return fmt.Errorf("unable to write --%s %s: %s", flag, quotedPath(path), util.SanitizeDisplay(pathErrorReason(err)))
}
