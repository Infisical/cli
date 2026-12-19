package cmd

import (
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/spf13/cobra"
)

type certOutputFiles struct {
	Cert, Key, Chain  string
	Force, IncludeKey bool
}

func (f certOutputFiles) any() bool { return f.Cert != "" || f.Key != "" || f.Chain != "" }

func (f certOutputFiles) wantsKey() bool { return f.Key != "" || f.IncludeKey }

// flags repeats the file flags in a suggested command, so it delivers the certificate the same way.
func (f certOutputFiles) flags() string {
	var flags string
	for _, file := range f.destinations() {
		flags += " --" + file.flag + " " + suggestedPath(file)
	}
	if f.Force {
		flags += " --force"
	}
	if f.IncludeKey {
		flags += " --include-private-key"
	}
	return flags
}

// certFileFlags are the flags that only apply to downloading one certificate.
var certFileFlags = []string{"output-certificate-file", "output-private-key-file", "output-chain-file", "force", "include-private-key"}

// rejectFlagsWithoutID refuses flags that need an ID when the command lists instead.
func rejectFlagsWithoutID(cmd *cobra.Command, flags []string, problem string) {
	for _, flag := range flags {
		if cmd.Flags().Changed(flag) {
			exitCertError(cmd, errInvalidFlag(flag, problem))
		}
	}
}

// readCertOutputFiles refuses a path that exists unless --force is given, before anything is sent,
// so an issued certificate isn't left unwritten because a file was already there.
func readCertOutputFiles(cmd *cobra.Command) (certOutputFiles, *util.CLIError) {
	var files certOutputFiles
	for _, f := range []struct {
		flag string
		path *string
	}{{"output-certificate-file", &files.Cert}, {"output-private-key-file", &files.Key}, {"output-chain-file", &files.Chain}} {
		*f.path, _ = cmd.Flags().GetString(f.flag)
		if cmd.Flags().Changed(f.flag) && strings.TrimSpace(*f.path) == "" {
			return files, errEmptyCertFlag(f.flag)
		}
	}
	files.Force, _ = cmd.Flags().GetBool("force")
	files.IncludeKey, _ = cmd.Flags().GetBool("include-private-key")
	return files, files.checkOverwrite()
}

type certOutputFile struct{ flag, path string }

// destinations are the requested files in the order they're written: the key first, so a failed key
// write leaves no certificate without its key.
func (f certOutputFiles) destinations() []certOutputFile {
	var files []certOutputFile
	for _, file := range []certOutputFile{{"output-private-key-file", f.Key}, {"output-certificate-file", f.Cert}, {"output-chain-file", f.Chain}} {
		if file.path != "" {
			files = append(files, file)
		}
	}
	return files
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

// sharedDestination returns two destinations that are one file: existing files as the OS identifies
// them, missing ones by name. It only reads, so a volume that joins names the text comparison keeps
// apart is caught when writing: by the exclusive create, or by write's check before each forced
// rename. err names a destination that can't be written.
func sharedDestination(files []certOutputFile) (file, other certOutputFile, shared bool, err error) {
	type known struct {
		file certOutputFile
		info os.FileInfo
		key  string
	}
	var seen []known
	for _, current := range files {
		info, key, idErr := destinationIdentity(current.path)
		if idErr != nil {
			return current, certOutputFile{}, false, idErr
		}
		for _, k := range seen {
			// os.SameFile is false on Windows when it can't reopen a path over 260 characters, so one
			// existing path typed twice is also caught by the path the OS reads. On Unix that is the
			// path as typed: a cleaned path drops ".." before a directory link is followed, which joins
			// distinct files.
			if (info != nil && k.info != nil && (os.SameFile(info, k.info) || sameOSPath(current.path, k.file.path))) || (key != "" && k.key != "" && sameMissingPath(key, k.key)) {
				return current, k.file, true, nil
			}
		}
		seen = append(seen, known{current, info, key})
	}
	return certOutputFile{}, certOutputFile{}, false, nil
}

func sameOSPath(a, b string) bool {
	a, errA := osPath(a)
	b, errB := osPath(b)
	return errA == nil && errB == nil && a == b
}

func errUnwritableOutput(file certOutputFile, err error) *util.CLIError {
	return errInvalidFlag(file.flag, fmt.Sprintf("%s can't be written: %s. Create any missing directory it goes through, point the link at an existing file, or pass the destination directly", quotedPath(file.path), util.SanitizeDisplay(pathErrorReason(err))))
}

func (f certOutputFiles) checkOverwrite() *util.CLIError {
	for _, file := range f.destinations() {
		// A missing path ending in a separator, "." or ".." would otherwise be written as a file named
		// after the directory.
		if os.IsPathSeparator(file.path[len(file.path)-1]) {
			return errInvalidFlag(file.flag, fmt.Sprintf("%s ends in a path separator: pass a file path", quotedPath(file.path)))
		}
		if _, name := splitPath(file.path); name == "." || name == ".." {
			return errInvalidFlag(file.flag, fmt.Sprintf("%s ends in %q, which names a directory: pass a file path", quotedPath(file.path), name))
		}
		// Lstat, so a symlink whose target is missing still counts as an existing name.
		if _, err := os.Lstat(file.path); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return errInvalidFlag(file.flag, fmt.Sprintf("%s can't be checked (%s)", quotedPath(file.path), util.SanitizeDisplay(pathErrorReason(err))))
		}
		info, err := os.Stat(file.path)
		// A dangling link, a link loop or an unreadable target would otherwise only fail on the write,
		// after issuance.
		if errors.Is(err, fs.ErrNotExist) {
			return errUnwritableOutput(file, errDanglingLink)
		}
		if err != nil {
			return errUnwritableOutput(file, err)
		}
		if info.IsDir() {
			return errInvalidFlag(file.flag, fmt.Sprintf("%s is a directory: pass a file path", quotedPath(file.path)))
		}
		// A pipe or device would block or never end when --force reads it to keep a copy, after the
		// certificate is already issued.
		if !info.Mode().IsRegular() {
			return errInvalidFlag(file.flag, fmt.Sprintf("%s is a device or pipe, not a regular file: pass the path of a regular file, such as cert.pem", quotedPath(file.path)))
		}
		if !f.Force {
			return errOutputFileExists(file.flag, file.path)
		}
	}
	file, other, shared, err := sharedDestination(f.destinations())
	if err != nil {
		return errUnwritableOutput(file, err)
	}
	if shared {
		return errFlagsConflict(file.flag, other.flag, "they name the same file")
	}
	return nil
}

// writeNewCertFile reports whether it created the file, so the caller removes it when the write fails.
func writeNewCertFile(path, contents string) (bool, error) {
	path, err := osPath(path)
	if err != nil {
		return false, err
	}
	dir, _ := splitPath(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return false, err
	}
	// O_EXCL so a file created since readCertOutputFiles checked the path, or one an earlier output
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

// recheckDestinations runs before anything is written: a directory link can be repointed, or a
// directory removed, while a request waits for approval, and two writes onto one file would replace
// the new key.
func (f certOutputFiles) recheckDestinations() error {
	file, other, shared, err := sharedDestination(f.destinations())
	if err != nil {
		return certFileError(file, err)
	}
	if shared {
		return fmt.Errorf("--%s %s and --%s %s now name the same file", other.flag, quotedPath(other.path), file.flag, quotedPath(file.path))
	}
	return nil
}

func certFileError(file certOutputFile, err error) error {
	return outputFileError(file.flag, file.path, err)
}

func outputFileError(flag, path string, err error) error {
	return fmt.Errorf("unable to write --%s %s: %s", flag, quotedPath(path), util.SanitizeDisplay(pathErrorReason(err)))
}

type previousCertFile struct {
	contents []byte
	info     os.FileInfo
}

// readReplacedCertFile reads the file a forced write replaces, or returns nil when there is none. The
// destination can change after checkOverwrite while a request waits for approval, so it opens without
// blocking and refuses anything but a regular file: reading a pipe would hang after issuance.
func readReplacedCertFile(target string) (*previousCertFile, error) {
	file, err := os.OpenFile(target, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("it is a device or pipe, not a regular file")
	}
	contents, err := io.ReadAll(file)
	if err != nil {
		return nil, err
	}
	return &previousCertFile{contents, info}, nil
}

// write tries to leave the files as they were when it fails: without --force it removes the files it
// created, and with --force every file is staged before any existing one is replaced, and the replaced
// ones are put back. The error names any file it couldn't remove or put back. The caller checks first
// that a requested key is there.
func (f certOutputFiles) write(bundle api.CertificateData) (err error) {
	contents := map[string]string{"output-private-key-file": bundle.PrivateKey, "output-certificate-file": bundle.Certificate, "output-chain-file": bundle.CertificateChain}
	if err := f.recheckDestinations(); err != nil {
		return err
	}
	if !f.Force {
		created := map[string]bool{}
		for i, file := range f.destinations() {
			var made bool
			if made, err = writeNewCertFile(file.path, ensureTrailingNewline(contents[file.flag])); made {
				created[file.flag] = true
			}
			if err != nil {
				err = certFileError(file, err)
				for _, done := range f.destinations()[:i+1] {
					if !created[done.flag] {
						continue
					}
					if removeErr := removeIfThere(done.path); removeErr != nil {
						err = fmt.Errorf("%w; --%s %s couldn't be removed and holds some or all of the new file, so delete it before running the command again (%s)", err, done.flag, quotedPath(done.path), util.SanitizeDisplay(pathErrorReason(removeErr)))
					}
				}
				return err
			}
		}
		return nil
	}

	staged := map[string]string{}
	defer func() {
		for _, file := range f.destinations() {
			path, ok := staged[file.flag]
			if !ok {
				continue
			}
			if removeErr := removeIfThere(path); removeErr != nil && err != nil {
				err = fmt.Errorf("%w; the temporary file %s beside --%s %s couldn't be removed and holds the new file (%s)", err, quotedPath(filepath.Base(path)), file.flag, quotedPath(file.path), util.SanitizeDisplay(pathErrorReason(removeErr)))
			}
		}
	}()
	for _, file := range f.destinations() {
		path, err := osPath(file.path)
		if err != nil {
			return certFileError(file, err)
		}
		dir, _ := splitPath(path)
		if err := os.MkdirAll(dir, 0755); err != nil {
			return certFileError(file, err)
		}
	}
	targets := map[string]string{}
	previous := map[string]*previousCertFile{}
	for _, file := range f.destinations() {
		target, err := forcedTarget(file.path)
		if err != nil {
			return certFileError(file, err)
		}
		targets[file.flag] = target
		mode := os.FileMode(0600)
		var prepare func(*os.File) error
		var ownerErr error
		old, err := readReplacedCertFile(target)
		if err != nil {
			return certFileError(file, err)
		}
		if old != nil {
			previous[file.flag] = old
			info := old.info
			// A service under another account may read the deployed certificate or chain, as its owner or
			// through its group. A new key stays private to whoever runs the CLI.
			if file.flag != "output-private-key-file" {
				mode = info.Mode().Perm()
				prepare = func(f *os.File) error {
					ownerErr = keepOwner(f, info)
					return ownerErr
				}
			}
		}
		path, err := util.StageFile(target, []byte(ensureTrailingNewline(contents[file.flag])), mode, prepare)
		if path != "" {
			staged[file.flag] = path
		}
		if ownerErr != nil {
			return fmt.Errorf("unable to keep the owner and group of --%s %s: %s", file.flag, quotedPath(file.path), util.SanitizeDisplay(pathErrorReason(ownerErr)))
		}
		if err != nil {
			return certFileError(file, err)
		}
	}
	replaced := map[string]os.FileInfo{}
	for i, file := range f.destinations() {
		var failed error
		// The volume can join two names the check compared as different, such as Pair.pem and pair.pem
		// on a case-insensitive Linux mount: renaming the second would replace the first.
		if info, err := os.Stat(targets[file.flag]); err == nil {
			for _, done := range f.destinations()[:i] {
				if os.SameFile(info, replaced[done.flag]) {
					failed = fmt.Errorf("--%s %s and --%s %s now name the same file", done.flag, quotedPath(done.path), file.flag, quotedPath(file.path))
					break
				}
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			failed = certFileError(file, err)
		}
		if failed == nil {
			if err := renameCertFile(staged[file.flag], targets[file.flag]); err != nil {
				failed = certFileError(file, err)
			}
		}
		if failed != nil {
			for _, done := range f.destinations()[:i] {
				if restoreErr := restoreCertFile(targets[done.flag], previous[done.flag]); restoreErr != nil {
					failed = fmt.Errorf("%w; --%s %s couldn't be put back and holds the new file (%s)", failed, done.flag, quotedPath(done.path), util.SanitizeDisplay(pathErrorReason(restoreErr)))
				}
			}
			return failed
		}
		delete(staged, file.flag)
		replaced[file.flag], _ = os.Stat(targets[file.flag])
	}
	return nil
}

// renameCertFile is os.Rename, swapped in tests to fail a later file after an earlier one is replaced.
var renameCertFile = os.Rename

// restoreCertFile puts back a file write replaced, or removes one it created.
func restoreCertFile(target string, previous *previousCertFile) error {
	if previous == nil {
		return removeIfThere(target)
	}
	path, err := util.StageFile(target, previous.contents, previous.info.Mode().Perm(), func(f *os.File) error {
		return keepOwner(f, previous.info)
	})
	if err == nil {
		if err = os.Rename(path, target); err == nil {
			return nil
		}
	}
	if path != "" {
		if removeErr := removeIfThere(path); removeErr != nil {
			return fmt.Errorf("%s, and the temporary file %s beside it, which holds the old file, couldn't be removed (%s)", pathErrorReason(err), quotedPath(filepath.Base(path)), pathErrorReason(removeErr))
		}
	}
	return err
}

// removeIfThere counts a file that is already gone as removed.
func removeIfThere(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func ensureTrailingNewline(contents string) string {
	if contents == "" || strings.HasSuffix(contents, "\n") {
		return contents
	}
	return contents + "\n"
}

// requireMaterial runs before any result is printed, so a missing certificate or key never follows
// output that looks like success. A reply that isn't the certificate, such as a proxy's sign-in page,
// decodes as no certificate and must not replace a deployed one.
func requireMaterial(cmd *cobra.Command, files certOutputFiles, bundle api.CertificateData) {
	if block, _ := pem.Decode([]byte(bundle.Certificate)); block == nil || block.Type != "CERTIFICATE" {
		exitCertError(cmd, fmt.Errorf("the response held no PEM certificate"),
			fmt.Sprintf("Unable to read certificate %s from Infisical. Nothing was written", util.SanitizeDisplay(bundle.CertificateID)))
	}
	if files.wantsKey() && bundle.PrivateKey == "" {
		exitCertError(cmd, errPrivateKeyUnavailable(bundle.CertificateID))
	}
}

// writeCertificateFiles runs before the result is printed, so stdout never shows a result whose files
// weren't written. retry is the command that delivers them again, so a failed write keeps the caller's
// choices, such as --remove-roots-from-chain on a request pickup.
func writeCertificateFiles(cmd *cobra.Command, files certOutputFiles, bundle api.CertificateData, retry string) {
	if !files.any() {
		return
	}
	if err := files.write(bundle); err != nil {
		exitCertError(cmd, errCertificateNotWritten(bundle.CertificateID, retry, err))
	}
}

// printCertificateOutput follows the printed result: it names the files written, or prints the
// certificate PEM (and the key with --include-private-key) when no file flag is given and the output
// is plain text.
func printCertificateOutput(cmd *cobra.Command, files certOutputFiles, bundle api.CertificateData, outputFormat string) {
	if files.any() {
		var written []string
		for _, file := range files.destinations() {
			written = append(written, writtenFileLabel(file))
		}
		certNotice(cmd, fmt.Sprintf("Wrote %s.", strings.Join(written, ", ")))
		if outputFormat == "" && files.IncludeKey {
			util.PrintStdout(ensureTrailingNewline(bundle.PrivateKey))
		}
		return
	}
	if outputFormat != "" {
		return
	}
	util.PrintStdout(ensureTrailingNewline(bundle.Certificate))
	if files.IncludeKey {
		util.PrintStdout(ensureTrailingNewline(bundle.PrivateKey))
	}
}

// writtenFileLabel shows the path as typed when it looks like an ordinary path, and the flag otherwise,
// so a credential pasted into a file flag isn't repeated. suggestablePath is too strict here: it hides
// cert.pem.
func writtenFileLabel(file certOutputFile) string {
	if isDisplayablePath(file.path) {
		return file.path
	}
	return "--" + file.flag
}

// suggestedPath is a file flag's value in a suggested command. util.SuggestedValue accepts only
// absolute paths without dots, so it would turn cert.pem into a placeholder.
func suggestedPath(file certOutputFile) string {
	// A shell expands a leading ~ in a pasted command, so the path would change.
	if isDisplayablePath(file.path) && strings.HasPrefix(file.path, "~") {
		return "'" + file.path + "'"
	}
	if isDisplayablePath(file.path) {
		return file.path
	}
	return "<" + file.flag + ">"
}
