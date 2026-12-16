package diagnostics

import (
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// In a container, os-release describes the image and the kernel is the host's.
func osVersion() string {
	name := ""
	if content, err := os.ReadFile("/etc/os-release"); err == nil {
		name = parseOSRelease(string(content))
	}
	var uts unix.Utsname
	if unix.Uname(&uts) == nil {
		kernel := "kernel " + unix.ByteSliceToString(uts.Release[:])
		if name == "" {
			return kernel
		}
		return name + ", " + kernel
	}
	return name
}

func parseOSRelease(content string) string {
	values := map[string]string{}
	for _, line := range strings.Split(content, "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found {
			continue
		}
		if unquoted, err := strconv.Unquote(value); err == nil {
			value = unquoted
		} else {
			value = strings.Trim(value, `'"`)
		}
		values[key] = value
	}
	if values["PRETTY_NAME"] != "" {
		return values["PRETTY_NAME"]
	}
	return strings.TrimSpace(values["NAME"] + " " + values["VERSION_ID"])
}
