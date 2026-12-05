package crypto

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"testing"

	"github.com/daviantegroup/drive-bucket/internal/kms"
)

type strict32ByteKMS struct {
	inner       kms.KeyWrapper
	unavailable bool
}

func (s *strict32ByteKMS) Provider() string    { return "strict-mock-kms" }
func (s *strict32ByteKMS) ActiveKeyID() string { return s.inner.ActiveKeyID() }

func (s *strict32ByteKMS) WrapDEK(ctx context.Context, plaintextDEK []byte) (string, []byte, error) {
	if len(plaintextDEK) != 32 {
		return "", nil, errors.New("strict-kms: WrapDEK only accepts exact 32-byte DEKs")
	}
	if s.unavailable {
		return "", nil, kms.ErrUnavailable
	}
	return s.inner.WrapDEK(ctx, plaintextDEK)
}

func (s *strict32ByteKMS) UnwrapDEK(ctx context.Context, keyID string, wrappedDEK []byte) ([]byte, error) {
	if s.unavailable {
		return nil, kms.ErrUnavailable
	}
	return s.inner.UnwrapDEK(ctx, keyID, wrappedDEK)
}

func buildSmallChunkCiphers(t *testing.T) map[string]*Cipher {
	t.Helper()
	k1, _ := GenerateMasterKey()
	c1, err := New(k1)
	if err != nil {
		t.Fatal(err)
	}
	c1.chunkSize = 128 // 128-byte chunks so 3.5 chunks = ~520 bytes (allows exhaustive every-byte mutation)

	kr, err := kms.NewLocalKeyring("kms-v1", k1, nil)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := NewWithKMS(kr)
	if err != nil {
		t.Fatal(err)
	}
	c2.chunkSize = 128
	return map[string]*Cipher{
		"DBK1": c1,
		"DBK2": c2,
	}
}

// TestExhaustiveEveryTruncationPointDBK1AndDBK2 truncates a multi-chunk stream at EVERY SINGLE
// byte position [0 .. len(enc)-1] and verifies both DecryptStream and DecryptRange fail closed
// without emitting unauthenticated bytes on chunk-boundary, header-only, or mid-frame truncations.
func TestExhaustiveEveryTruncationPointDBK1AndDBK2(t *testing.T) {
	ciphers := buildSmallChunkCiphers(t)
	plain := make([]byte, 128*3+47) // 4 chunks (3 full + 1 final partial)
	if _, err := io.ReadFull(rand.Reader, plain); err != nil {
		t.Fatal(err)
	}

	for mode, c := range ciphers {
		t.Run(mode, func(t *testing.T) {
			var encBuf bytes.Buffer
			if _, _, err := c.EncryptStream(&encBuf, bytes.NewReader(plain)); err != nil {
				t.Fatal(err)
			}
			enc := encBuf.Bytes()

			for cut := 0; cut < len(enc); cut++ {
				truncated := enc[:cut]

				if _, err := c.DecryptStream(io.Discard, bytes.NewReader(truncated)); err == nil {
					t.Fatalf("%s cut=%d/%d: DecryptStream unexpectedly succeeded", mode, cut, len(enc))
				}

				// Early 5-byte range read MUST ALSO fail closed before emitting any bytes!
				var earlyOut bytes.Buffer
				if _, err := c.DecryptRange(&earlyOut, bytes.NewReader(truncated), 0, 5); err == nil {
					t.Fatalf("%s cut=%d/%d: DecryptRange(0,5) unexpectedly succeeded", mode, cut, len(enc))
				}
				if earlyOut.Len() != 0 {
					t.Fatalf("%s cut=%d/%d: DecryptRange emitted %d bytes on truncated stream", mode, cut, len(enc), earlyOut.Len())
				}

				// MaxInt64 overflow probe on truncated stream must also fail closed without overflow panic
				if _, err := c.DecryptRange(io.Discard, bytes.NewReader(truncated), math.MaxInt64, 64); err == nil {
					t.Fatalf("%s cut=%d/%d: DecryptRange(MaxInt64) unexpectedly succeeded", mode, cut, len(enc))
				}
			}

			// Forged chunk-boundary truncation: cut off chunks 2..3 after chunk 1 AND flip chunk 1's flag 0x00 -> 0x01
			hdrLen := headerSizeV1
			if mode == "DBK2" {
				kidLen := int(binary.BigEndian.Uint16(enc[9:11]))
				wLen := int(binary.BigEndian.Uint16(enc[11:13]))
				hdrLen = 13 + kidLen + wLen
			}
			fullFrame := 5 + 128 + gcmTagSz
			forged := append([]byte(nil), enc[:hdrLen+2*fullFrame]...)
			forged[hdrLen+fullFrame+4] = 0x01 // forge final flag on chunk 1!

			var forgedOut bytes.Buffer
			if _, err := c.DecryptRange(&forgedOut, bytes.NewReader(forged), 0, 4); !errors.Is(err, ErrAuthentication) {
				t.Fatalf("%s forged final flag: expected ErrAuthentication, got %v", mode, err)
			}
			if forgedOut.Len() != 0 {
				t.Fatalf("%s forged final flag emitted %d unverified bytes", mode, forgedOut.Len())
			}

			// Valid MaxInt64 offset on intact stream must return (0, nil) cleanly without int64 overflow
			n, err := c.DecryptRange(&forgedOut, bytes.NewReader(enc), math.MaxInt64, math.MaxInt64)
			if err != nil || n != 0 {
				t.Fatalf("%s DecryptRange(MaxInt64) on valid stream = (%d, %v), want (0, nil)", mode, n, err)
			}
		})
	}
}

// TestExhaustiveEveryByteBitFlipAndTrailingGarbage flips bits at EVERY byte index [0 .. len(enc)-1]
// and appends trailing bytes to prove 100% tamper rejection across DecryptStream and DecryptRange.
func TestExhaustiveEveryByteBitFlipAndTrailingGarbage(t *testing.T) {
	ciphers := buildSmallChunkCiphers(t)
	plain := make([]byte, 128*2+31)
	_, _ = io.ReadFull(rand.Reader, plain)

	for mode, c := range ciphers {
		t.Run(mode, func(t *testing.T) {
			var encBuf bytes.Buffer
			if _, _, err := c.EncryptStream(&encBuf, bytes.NewReader(plain)); err != nil {
				t.Fatal(err)
			}
			orig := encBuf.Bytes()

			for pos := 0; pos < len(orig); pos++ {
				mut := append([]byte(nil), orig...)
				mut[pos] ^= 0x01
				if _, err := c.DecryptStream(io.Discard, bytes.NewReader(mut)); err == nil {
					t.Fatalf("%s bitflip at pos=%d/%d accepted by DecryptStream", mode, pos, len(orig))
				}
				if _, err := c.DecryptRange(io.Discard, bytes.NewReader(mut), 0, int64(len(plain))); err == nil {
					t.Fatalf("%s bitflip at pos=%d/%d accepted by DecryptRange", mode, pos, len(orig))
				}
			}

			// Trailing garbage bytes (1 byte and 64 bytes) rejected even when reading only byte 0!
			for _, extra := range []int{1, 21, 64} {
				withTail := append(append([]byte(nil), orig...), make([]byte, extra)...)
				var out bytes.Buffer
				if _, err := c.DecryptRange(&out, bytes.NewReader(withTail), 0, 1); !errors.Is(err, ErrAuthentication) {
					t.Fatalf("%s +%d trailing bytes: expected ErrAuthentication, got %v", mode, extra, err)
				}
				if out.Len() != 0 {
					t.Fatalf("%s +%d trailing bytes emitted %d bytes", mode, extra, out.Len())
				}
			}
		})
	}
}

func TestWrapKeyKW3LargePayloadDomainSeparationAndLegacyKW2Compat(t *testing.T) {
	k1, _ := GenerateMasterKey()
	kr, _ := kms.NewLocalKeyring("kms-v1", k1, nil)
	mockKMS := &strict32ByteKMS{inner: kr}
	c, err := NewWithKMS(mockKMS)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// 1. Wrap a 32 KiB credential blob (8x OCI KMS's 4 KiB limit) through strict32ByteKMS
	largeSecret := make([]byte, 32*1024)
	_, _ = io.ReadFull(rand.Reader, largeSecret)

	wrapped, err := c.WrapKey(largeSecret)
	if err != nil {
		t.Fatalf("WrapKey(32 KiB) failed: %v", err)
	}
	if !bytes.HasPrefix(wrapped, []byte("KW3:")) {
		t.Fatalf("expected KW3: envelope prefix, got %q", wrapped[:4])
	}
	unwrapped, err := c.UnwrapKey(wrapped)
	if err != nil || !bytes.Equal(unwrapped, largeSecret) {
		t.Fatalf("UnwrapKey(32 KiB) mismatch: err=%v", err)
	}

	// Tampering any byte in KW3 header/AAD/ciphertext must fail closed with ErrAuthentication
	for _, idx := range []int{4, 8, 12, len(wrapped) - 20, len(wrapped) - 1} {
		bad := append([]byte(nil), wrapped...)
		bad[idx] ^= 0x01
		if _, err := c.UnwrapKey(bad); !errors.Is(err, ErrAuthentication) {
			t.Fatalf("KW3 tamper at %d: expected ErrAuthentication, got %v", idx, err)
		}
	}

	// 2. Verify legacy KW2 blob backward compatibility
	dek := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, dek)
	kid, wrappedDEK, err := kr.WrapDEK(context.Background(), dek)
	if err != nil {
		t.Fatal(err)
	}
	legacyKW2 := make([]byte, 4+2+len(kid)+len(wrappedDEK))
	copy(legacyKW2[0:4], "KW2:")
	binary.BigEndian.PutUint16(legacyKW2[4:6], uint16(len(kid)))
	copy(legacyKW2[6:6+len(kid)], kid)
	copy(legacyKW2[6+len(kid):], wrappedDEK)

	gotKW2, err := c.UnwrapKey(legacyKW2)
	if err != nil || !bytes.Equal(gotKW2, dek) {
		t.Fatalf("legacy KW2 unwrap failed: %v", err)
	}

	// 3. Transient KMS unavailability must return ErrKMSUnavailable (NOT ErrAuthentication!)
	var objBuf bytes.Buffer
	if _, _, err := c.EncryptStream(&objBuf, bytes.NewReader([]byte("hello-kms"))); err != nil {
		t.Fatal(err)
	}

	mockKMS.unavailable = true
	if _, err := c.DecryptStream(io.Discard, bytes.NewReader(objBuf.Bytes())); !errors.Is(err, ErrKMSUnavailable) || errors.Is(err, ErrAuthentication) {
		t.Fatalf("expected ErrKMSUnavailable (not ErrAuthentication) on KMS outage, got %v", err)
	}
	if _, err := c.DecryptRange(io.Discard, bytes.NewReader(objBuf.Bytes()), 0, 5); !errors.Is(err, ErrKMSUnavailable) || errors.Is(err, ErrAuthentication) {
		t.Fatalf("expected ErrKMSUnavailable from DecryptRange on KMS outage, got %v", err)
	}
	if _, err := c.UnwrapKey(wrapped); !errors.Is(err, ErrKMSUnavailable) || errors.Is(err, ErrAuthentication) {
		t.Fatalf("expected ErrKMSUnavailable from UnwrapKey on KMS outage, got %v", err)
	}
}

func FuzzDecryptStreamAndRangeSafety(f *testing.F) {
	k1, _ := GenerateMasterKey()
	kr, _ := kms.NewLocalKeyring("fuzz-k1", k1, nil)
	c, _ := NewWithKMS(kr, k1)
	c.chunkSize = 64

	plain := bytes.Repeat([]byte("0123456789abcdef"), 15) // 240 bytes (~3.75 chunks)
	var enc1, enc2 bytes.Buffer
	cDBK1, _ := New(k1)
	cDBK1.chunkSize = 64
	_, _, _ = cDBK1.EncryptStream(&enc1, bytes.NewReader(plain))
	_, _, _ = c.EncryptStream(&enc2, bytes.NewReader(plain))

	f.Add(enc1.Bytes(), int64(0), int64(50))
	f.Add(enc2.Bytes(), int64(60), int64(100))
	f.Add(enc2.Bytes()[:len(enc2.Bytes())/2], int64(0), int64(10))

	f.Fuzz(func(t *testing.T, data []byte, off, length int64) {
		_, _ = c.DecryptStream(io.Discard, bytes.NewReader(data))
		var out bytes.Buffer
		n, err := c.DecryptRange(&out, bytes.NewReader(data), off, length)
		if err == nil && n != int64(out.Len()) {
			t.Fatalf("DecryptRange returned n=%d != out.Len()=%d", n, out.Len())
		}
	})
}
