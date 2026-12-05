package crypto

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"testing"

	"github.com/daviantegroup/drive-bucket/internal/kms"
)

func TestDBK2EnvelopeRoundTripAndRangeSeek(t *testing.T) {
	k1, _ := GenerateMasterKey()
	kr, err := kms.NewLocalKeyring("key-2026-01", k1, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewWithKMS(kr)
	if err != nil {
		t.Fatal(err)
	}
	if !c.IsEnvelopeMode() || c.Provider() != "local" || c.ActiveKeyID() != "key-2026-01" {
		t.Fatalf("unexpected cipher metadata: env=%v prov=%q kid=%q", c.IsEnvelopeMode(), c.Provider(), c.ActiveKeyID())
	}

	sizes := []int{0, 1, 17, int(DefaultChunkSize), int(DefaultChunkSize) + 1, 200*1024 + 333}
	for _, sz := range sizes {
		plain := make([]byte, sz)
		_, _ = io.ReadFull(rand.Reader, plain)

		var enc bytes.Buffer
		pn, cn, err := c.EncryptStream(&enc, bytes.NewReader(plain))
		if err != nil || pn != int64(sz) || cn == 0 {
			t.Fatalf("EncryptStream(%d): pn=%d cn=%d err=%v", sz, pn, cn, err)
		}
		if !bytes.HasPrefix(enc.Bytes(), []byte(MagicV2)) {
			t.Fatalf("expected DBK2 magic prefix")
		}

		var dec bytes.Buffer
		dn, err := c.DecryptStream(&dec, bytes.NewReader(enc.Bytes()))
		if err != nil || dn != int64(sz) || !bytes.Equal(dec.Bytes(), plain) {
			t.Fatalf("DecryptStream(%d): dn=%d err=%v", sz, dn, err)
		}

		// Test DecryptRange across chunk boundaries for multi-chunk blobs
		if sz > 70000 {
			var rng bytes.Buffer
			off := int64(DefaultChunkSize) - 100
			length := int64(5000)
			rn, err := c.DecryptRange(&rng, bytes.NewReader(enc.Bytes()), off, length)
			if err != nil || rn != length || !bytes.Equal(rng.Bytes(), plain[off:off+length]) {
				t.Fatalf("DecryptRange(%d): rn=%d err=%v", sz, rn, err)
			}
		}
	}
}

func TestZeroDowntimeRotationDBK1AndDBK2(t *testing.T) {
	k1, _ := GenerateMasterKey()
	k2, _ := GenerateMasterKey()
	k3, _ := GenerateMasterKey()

	// Step 1: Legacy DBK1 object encrypted under k1
	legacyCipher, err := New(k1)
	if err != nil {
		t.Fatal(err)
	}
	plainA := bytes.Repeat([]byte("legacy-dbk1-payload-"), 5000)
	var encA bytes.Buffer
	if _, _, err := legacyCipher.EncryptStream(&encA, bytes.NewReader(plainA)); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(encA.Bytes(), []byte(Magic)) {
		t.Fatalf("expected DBK1 prefix")
	}

	// Step 2: Upgrade to DBK2 keyring with k2 active and k1 retired
	kr, err := kms.NewLocalKeyring("k2", k2, map[string][]byte{"k1": k1})
	if err != nil {
		t.Fatal(err)
	}
	envCipher, err := NewWithKMS(kr, k1)
	if err != nil {
		t.Fatal(err)
	}

	// Encrypt Object B as DBK2 under k2
	plainB := []byte("dbk2-under-k2-secret-data")
	var encB bytes.Buffer
	if _, _, err := envCipher.EncryptStream(&encB, bytes.NewReader(plainB)); err != nil {
		t.Fatal(err)
	}

	// Step 3: Zero-downtime rotate keyring to k3
	if err := kr.Rotate("k3", k3); err != nil {
		t.Fatal(err)
	}
	plainC := []byte("dbk2-under-k3-fresh-data")
	var encC bytes.Buffer
	if _, _, err := envCipher.EncryptStream(&encC, bytes.NewReader(plainC)); err != nil {
		t.Fatal(err)
	}

	// All three objects (DBK1/k1, DBK2/k2, DBK2/k3) decrypt seamlessly!
	for name, tc := range map[string]struct {
		enc   []byte
		plain []byte
	}{
		"DBK1-k1": {encA.Bytes(), plainA},
		"DBK2-k2": {encB.Bytes(), plainB},
		"DBK2-k3": {encC.Bytes(), plainC},
	} {
		var out bytes.Buffer
		if _, err := envCipher.DecryptStream(&out, bytes.NewReader(tc.enc)); err != nil {
			t.Fatalf("%s DecryptStream failed: %v", name, err)
		}
		if !bytes.Equal(out.Bytes(), tc.plain) {
			t.Fatalf("%s plaintext mismatch", name)
		}
	}

	// Range read on legacy DBK1 also works through envCipher
	var rngA bytes.Buffer
	if _, err := envCipher.DecryptRange(&rngA, bytes.NewReader(encA.Bytes()), 65000, 1024); err != nil {
		t.Fatalf("DBK1 DecryptRange via envCipher failed: %v", err)
	}
	if !bytes.Equal(rngA.Bytes(), plainA[65000:66024]) {
		t.Fatalf("DBK1 DecryptRange mismatch")
	}

	// WrapKey / UnwrapKey in KW2 mode and legacy mode
	secret := []byte("my-scoped-s3-credentials-json")
	wrapped, err := envCipher.WrapKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	unwrapped, err := envCipher.UnwrapKey(wrapped)
	if err != nil || !bytes.Equal(unwrapped, secret) {
		t.Fatalf("WrapKey/UnwrapKey KW2 failed: %v", err)
	}
}

func TestDBK2TamperingRejected(t *testing.T) {
	k1, _ := GenerateMasterKey()
	kr, _ := kms.NewLocalKeyring("k1", k1, nil)
	c, _ := NewWithKMS(kr)

	var enc bytes.Buffer
	_, _, err := c.EncryptStream(&enc, bytes.NewReader([]byte("super sensitive payload")))
	if err != nil {
		t.Fatal(err)
	}
	orig := enc.Bytes()

	// 1. Tamper KeyID byte in DBK2 header
	t1 := append([]byte(nil), orig...)
	t1[13] ^= 0x01
	if _, err := c.DecryptStream(io.Discard, bytes.NewReader(t1)); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("expected ErrAuthentication on tampered KeyID, got %v", err)
	}

	// 2. Tamper wrapped DEK byte
	t2 := append([]byte(nil), orig...)
	t2[16] ^= 0x80
	if _, err := c.DecryptStream(io.Discard, bytes.NewReader(t2)); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("expected ErrAuthentication on tampered wrapped DEK, got %v", err)
	}

	// 3. Tamper payload ciphertext byte
	t3 := append([]byte(nil), orig...)
	t3[len(t3)-2] ^= 0xFF
	if _, err := c.DecryptStream(io.Discard, bytes.NewReader(t3)); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("expected ErrAuthentication on tampered payload, got %v", err)
	}

	// 4. Append trailing garbage byte
	t4 := append(append([]byte(nil), orig...), 0x42)
	if _, err := c.DecryptStream(io.Discard, bytes.NewReader(t4)); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("expected ErrAuthentication on trailing byte, got %v", err)
	}

	// 5. Truncate stream
	t5 := orig[:len(orig)-5]
	if _, err := c.DecryptStream(io.Discard, bytes.NewReader(t5)); !errors.Is(err, ErrTruncatedStream) {
		t.Fatalf("expected ErrTruncatedStream on truncated stream, got %v", err)
	}
}
