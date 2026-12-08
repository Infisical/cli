//go:build !windows

package gatewayv2

import (
	"os"
	"syscall"
)

func ownedByAnotherUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) != os.Geteuid()
}
