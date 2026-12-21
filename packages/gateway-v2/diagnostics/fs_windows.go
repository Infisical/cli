//go:build windows

package diagnostics

import "os"

func makePrivateDir(dir string) error { return os.MkdirAll(dir, 0o700) }

func checkPrivateDir(string) error { return nil }

func ChownToSudoUser(*os.File) {}

func isTrustedSocket(string) bool { return true }

func isTrustedLogFile(string) bool { return true }
