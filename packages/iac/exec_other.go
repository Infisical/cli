//go:build !linux

package iac

import "errors"

func isolateFromChildren() error {
	return errors.New("infrastructure runs execute in Linux containers")
}

func endStrays() {}
