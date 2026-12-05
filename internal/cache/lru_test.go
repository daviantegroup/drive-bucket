package cache

import (
	"bytes"
	"io"
	"testing"
)

func TestDiskLRUPutOpenEvict(t *testing.T) {
	c, err := NewDiskLRU(t.TempDir(), 20)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := c.Put("k1", bytes.NewReader([]byte("0123456789"))); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Put("k2", bytes.NewReader([]byte("abcdefghij"))); err != nil {
		t.Fatal(err)
	}
	// Touch k1 so k2 becomes least-recently-used
	f, sz, ok := c.Open("k1")
	if !ok || sz != 10 {
		t.Fatalf("expected k1 hit, got ok=%v sz=%d", ok, sz)
	}
	got, _ := io.ReadAll(f)
	_ = f.Close()
	if string(got) != "0123456789" {
		t.Fatalf("unexpected content %q", got)
	}

	// Adding k3 (10 bytes) should evict k2
	if _, err := c.Put("k3", bytes.NewReader([]byte("ABCDEFGHIJ"))); err != nil {
		t.Fatal(err)
	}
	if f2, _, ok := c.Open("k2"); ok {
		_ = f2.Close()
		t.Fatalf("expected k2 to be evicted")
	}
	if f3, _, ok := c.Open("k3"); !ok {
		t.Fatalf("expected k3 to be cached")
	} else {
		_ = f3.Close()
	}

	// Pinning k1 protects it from eviction even when over capacity
	c.Pin("k1")
	if _, err := c.Put("k4", bytes.NewReader([]byte("1111111111"))); err != nil {
		t.Fatal(err)
	}
	if f1, _, ok := c.Open("k1"); !ok {
		t.Fatalf("pinned k1 must not be evicted")
	} else {
		_ = f1.Close()
	}
	c.Unpin("k1")
}
