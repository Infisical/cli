//go:build windows

package gatewayv2

import "os"

func ownedByAnotherUser(os.FileInfo) bool {
	return false
}
