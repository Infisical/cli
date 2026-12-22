package diagnostics

import (
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/sys/windows/registry"
)

func osVersion() string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer key.Close()

	product, _, _ := key.GetStringValue("ProductName")
	release, _, _ := key.GetStringValue("DisplayVersion")
	if release == "" {
		release, _, _ = key.GetStringValue("ReleaseId")
	}
	build, _, _ := key.GetStringValue("CurrentBuild")
	revision, _, revisionErr := key.GetIntegerValue("UBR")

	// Windows 11 still reports "Windows 10" as its product name; its builds start at 22000.
	if number, err := strconv.Atoi(build); err == nil && number >= 22000 && strings.HasPrefix(product, "Windows 10") {
		product = "Windows 11" + strings.TrimPrefix(product, "Windows 10")
	}

	parts := []string{}
	if product != "" {
		parts = append(parts, product)
	}
	if release != "" {
		parts = append(parts, release)
	}
	if build != "" {
		if revisionErr == nil {
			build = fmt.Sprintf("%s.%d", build, revision)
		}
		parts = append(parts, "build "+build)
	}
	return strings.Join(parts, ", ")
}
