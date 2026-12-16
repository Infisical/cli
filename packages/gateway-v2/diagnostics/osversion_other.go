//go:build !linux && !darwin && !windows

package diagnostics

func osVersion() string { return "" }
