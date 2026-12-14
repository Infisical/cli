//go:build windows

package diagnostics

func checkPrivateDir(string) error { return nil }

func ChownToSudoUser(string) {}
