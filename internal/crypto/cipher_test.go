package crypto

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	key, err := GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey: %v", err)
	}
	c, err := New(key)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	sizes := []int{0, 1, 17, int(DefaultChunkSize), int(DefaultChunkSize) + 1, int(DefaultChunkSize)*3 + 1234}
	for _, sz := range sizes {
		plain := make([]byte, sz)
		if _, err := rand.Read(plain); err != nil {
			t.Fatal(err)
		}

		var enc bytes.Buffer
		pBytes, cBytes, err := c.EncryptStream(&enc, bytes.NewReader(plain))
		if err != nil {
			t.Fatalf("size=%d EncryptStream: %v", sz, err)
		}
		if pBytes != int64(sz) || cBytes != int64(enc.Len()) {
			t.Fatalf("size=%d byte count mismatch: plain=%d cipher=%d len=%d", sz, pBytes, cBytes, enc.Len())
		}

		var dec bytes.Buffer
		decBytes, err := c.DecryptStream(&dec, bytes.NewReader(enc.Bytes()))
		if err != nil {
			t.Fatalf("size=%d DecryptStream: %v", sz, err)
		}
		if decBytes != int64(sz) || !bytes.Equal(plain, dec.Bytes()) {
			t.Fatalf("size=%d decrypted mismatch", sz)
		}
	}
}

func TestTamperDetection(t *testing.T) {
	key, _ := GenerateMasterKey()
	c, _ := New(key)

	plain := bytes.Repeat([]byte("enterprise-storage-data-"), 5000)
	var enc bytes.Buffer
	if _, _, err := c.EncryptStream(&enc, bytes.NewReader(plain)); err != nil {
		t.Fatal(err)
	}

	// Flip a bit in the ciphertext payload
	tampered := append([]byte(nil), enc.Bytes()...)
	tampered[len(tampered)-10] ^= 0xFF
	var out bytes.Buffer
	if _, err := c.DecryptStream(&out, bytes.NewReader(tampered)); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("expected ErrAuthentication on bit flip, got %v", err)
	}

	// Truncate the stream
	truncated := enc.Bytes()[:len(enc.Bytes())/2]
	out.Reset()
	if _, err := c.DecryptStream(&out, bytes.NewReader(truncated)); err == nil {
		t.Fatalf("expected error on truncated stream")
	}

	// Wrong key must fail authentication
	otherKey, _ := GenerateMasterKey()
	otherCipher, _ := New(otherKey)
	out.Reset()
	if _, err := otherCipher.DecryptStream(&out, bytes.NewReader(enc.Bytes())); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("expected ErrAuthentication with wrong key, got %v", err)
	}
}

func TestDecryptRangeSeekAcrossChunks(t *testing.T) {
	key, _ := GenerateMasterKey()
	c, _ := New(key)

	// 3.5 chunks (~224 KiB)
	plain := make([]byte, int(DefaultChunkSize)*3+32768)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}

	var enc bytes.Buffer
	if _, _, err := c.EncryptStream(&enc, bytes.NewReader(plain)); err != nil {
		t.Fatal(err)
	}

	cases := [][2]int64{
		{0, 100},
		{int64(DefaultChunkSize) - 50, 200},          // crosses chunk 0 -> 1
		{int64(DefaultChunkSize)*2 + 123, 70000},     // crosses chunk 2 -> 3
		{int64(len(plain)) - 16, 16},                 // tail of final chunk
		{int64(len(plain)) - 10, 500},                // clamps cleanly at EOF
	}
	for _, tc := range cases {
		off, length := tc[0], tc[1]
		var out bytes.Buffer
		n, err := c.DecryptRange(&out, bytes.NewReader(enc.Bytes()), off, length)
		if err != nil {
			t.Fatalf("DecryptRange(%d, %d): %v", off, length, err)
		}
		end := off + length
		if end > int64(len(plain)) {
			end = int64(len(plain))
		}
		want := plain[off:end]
		if n != int64(len(want)) || !bytes.Equal(out.Bytes(), want) {
			t.Fatalf("DecryptRange(%d, %d) mismatch: got %d bytes want %d", off, length, n, len(want))
		}
	}
}
