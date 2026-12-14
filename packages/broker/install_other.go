//go:build !linux

package broker

import (
	"context"
	"errors"
)

func lockDown() {}

func Start(context.Context, *Config, []byte) error {
	return errors.New("the CI broker runs on Linux runners only")
}
