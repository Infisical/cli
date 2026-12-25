package webaccess_test

import (
	"context"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/stretchr/testify/require"
)

const recoverWait = 5 * time.Second

// echoHandler answers each browser frame with its text, and runs a frame reading "panic" or "panic later" as told.
func echoHandler(ctx context.Context, s *webaccess.Session) error {
	if err := s.SendReady("", ""); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case raw, ok := <-s.Inbound:
			if !ok {
				return nil
			}
			switch string(raw) {
			case "panic":
				panic("a driver bug")
			case "panic later":
				s.Go(func() { panic("a driver bug on another goroutine") })
			default:
				if err := s.SendOutput(string(raw), ""); err != nil {
					return err
				}
			}
		}
	}
}

func startEchoSession(t *testing.T) *webaccesstest.Harness {
	t.Helper()
	h := webaccesstest.Start(t, webaccesstest.Config{Handler: echoHandler})
	h.Expect(string(webaccess.TerminalReady), recoverWait)
	return h
}

func TestDriverPanicEndsOnlyItsOwnSession(t *testing.T) {
	for _, trigger := range []string{"panic", "panic later"} {
		t.Run(trigger, func(t *testing.T) {
			failing := startEchoSession(t)
			other := startEchoSession(t)

			failing.SendRaw([]byte(trigger))
			_ = failing.WaitClosed(recoverWait)

			other.SendRaw([]byte("still here"))
			require.Equal(t, "still here", other.Expect(string(webaccess.TerminalOutput), recoverWait).String("data"))
		})
	}
}

func TestGoStopsWhatPanicked(t *testing.T) {
	stopped := make(chan struct{})
	webaccess.Go(func() { close(stopped) }, func() { panic("a driver bug") })
	select {
	case <-stopped:
	case <-time.After(recoverWait):
		t.Fatal("stop was not called after a panic")
	}

	finished := make(chan struct{})
	webaccess.Go(func() { t.Error("stop was called without a panic") }, func() { close(finished) })
	<-finished
}
