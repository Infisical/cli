package webaccess

import (
	"fmt"
	"runtime/debug"

	"github.com/rs/zerolog/log"
)

// Go runs fn on a goroutine of its own. One worker process runs every browser session on the gateway, so a panic
// in a driver must end only the session it belongs to: Go logs it and calls stop, which closes what fn served.
func Go(stop func(), fn func()) {
	go func() {
		defer Recover(stop)
		fn()
	}()
}

// Recover, deferred, handles a panic as Go does.
func Recover(stop func()) {
	r := recover()
	if r == nil {
		return
	}
	log.Error().Str("panic", fmt.Sprint(r)).Str("stack", string(debug.Stack())).Msg("A PAM web access session failed and was ended")
	if stop != nil {
		stop()
	}
}
