package util

import "runtime"

var IsWindows = runtime.GOOS == "windows"
