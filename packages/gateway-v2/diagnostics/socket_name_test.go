package diagnostics

import "testing"

func TestSocketNameKeepsDistinctNamesApart(t *testing.T) {
	if socketName("gw-1") != socketPrefix+"gw-1"+socketSuffix {
		t.Fatalf("a safe name should be used as is, got %s", socketName("gw-1"))
	}
	if socketName("a.b") == socketName("a_b") {
		t.Fatal("names that differ only in unsafe characters share a socket")
	}
}
