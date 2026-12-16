package diagnostics

import "golang.org/x/sys/unix"

func osVersion() string {
	version, err := unix.Sysctl("kern.osproductversion")
	if err != nil || version == "" {
		return ""
	}
	return "macOS " + version
}
