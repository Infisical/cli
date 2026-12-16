//go:build windows

package diagnostics

import "os"

func checkPrivateDir(string) error { return nil }

func ChownToSudoUser(*os.File) {}

func isTrustedSocket(string) bool { return true }

func isTrustedLogFile(string) bool { return true }
