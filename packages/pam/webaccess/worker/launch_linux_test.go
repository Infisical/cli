package worker

import (
	"os"
	"runtime"
	"runtime/debug"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPrivateMemoryCountsAllocationsButNotSharedCode(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	code, err := unix.Mmap(int(file.Fd()), 0, int(info.Size()), unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(code)

	pageSize := os.Getpagesize()
	measure := func() int64 {
		used, err := privateMemory(os.Getpid())
		if err != nil {
			t.Fatal(err)
		}
		return int64(used)
	}

	// So the allocation below can't reuse pages an earlier run freed but kept
	debug.FreeOSMemory()
	before := measure()
	var sum byte
	for i := 0; i < len(code); i += pageSize {
		sum += code[i]
	}
	afterCode := measure()
	if grew := afterCode - before; grew > int64(len(code))/4 {
		t.Fatalf("reading %d MiB of the binary added %d MiB of private memory", len(code)>>20, grew>>20)
	}

	allocated := make([]byte, 64<<20)
	for i := 0; i < len(allocated); i += pageSize {
		allocated[i] = sum + 1
	}
	if grew := measure() - afterCode; grew < 32<<20 {
		t.Fatalf("allocating 64 MiB added only %d MiB of private memory", grew>>20)
	}
	runtime.KeepAlive(allocated)
}
