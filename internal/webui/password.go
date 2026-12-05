package webui

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	pbkdf2Prefix            = "pbkdf2$sha256$"
	DefaultPBKDF2Iterations = 210000
	runtimePBKDF2Iterations = 60000
	pbkdf2SaltLen           = 16
	pbkdf2KeyLen            = 32
)

type passwordVerifier struct {
	iterations int
	salt       []byte
	dk         []byte
}

// HashPassword produces an OWASP-recommended PBKDF2-HMAC-SHA256 password hash string
// ("pbkdf2$sha256$210000$<salt-hex>$<dk-hex>") suitable for storing in config.json or DBKT_UI_PASS.
func HashPassword(password string) (string, error) {
	return hashPasswordWithIter(password, DefaultPBKDF2Iterations)
}

func hashPasswordWithIter(password string, iterations int) (string, error) {
	if password == "" {
		return "", errors.New("webui: password cannot be empty")
	}
	if iterations < 10000 {
		iterations = DefaultPBKDF2Iterations
	}
	salt := make([]byte, pbkdf2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk := pbkdf2SHA256([]byte(password), salt, iterations, pbkdf2KeyLen)
	return fmt.Sprintf("%s%d$%s$%s", pbkdf2Prefix, iterations, hex.EncodeToString(salt), hex.EncodeToString(dk)), nil
}

func newPasswordVerifier(configured string) (passwordVerifier, error) {
	if strings.HasPrefix(configured, pbkdf2Prefix) {
		rest := strings.TrimPrefix(configured, pbkdf2Prefix)
		parts := strings.Split(rest, "$")
		if len(parts) != 3 {
			return passwordVerifier{}, errors.New("webui: malformed pbkdf2 password hash")
		}
		iter, err := strconv.Atoi(parts[0])
		if err != nil || iter < 10000 || iter > 5000000 {
			return passwordVerifier{}, errors.New("webui: invalid pbkdf2 iteration count")
		}
		salt, err := hex.DecodeString(parts[1])
		if err != nil || len(salt) < 8 {
			return passwordVerifier{}, errors.New("webui: invalid pbkdf2 salt")
		}
		dk, err := hex.DecodeString(parts[2])
		if err != nil || len(dk) != pbkdf2KeyLen {
			return passwordVerifier{}, errors.New("webui: invalid pbkdf2 derived key")
		}
		return passwordVerifier{iterations: iter, salt: salt, dk: dk}, nil
	}

	// Plaintext password configured via env/config -> salt & hash in memory with PBKDF2-HMAC-SHA256
	salt := make([]byte, pbkdf2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return passwordVerifier{}, err
	}
	dk := pbkdf2SHA256([]byte(configured), salt, runtimePBKDF2Iterations, pbkdf2KeyLen)
	return passwordVerifier{iterations: runtimePBKDF2Iterations, salt: salt, dk: dk}, nil
}

func (v passwordVerifier) verify(candidate string) bool {
	got := pbkdf2SHA256([]byte(candidate), v.salt, v.iterations, len(v.dk))
	return subtle.ConstantTimeCompare(got, v.dk) == 1
}

// pbkdf2SHA256 implements RFC 8018 Section 5.2 PBKDF2-HMAC-SHA256 using only the Go standard library.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen

	var blockIdx [4]byte
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	t := make([]byte, hashLen)

	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(blockIdx[:], uint32(block))
		prf.Write(blockIdx[:])
		u = prf.Sum(u[:0])
		copy(t, u)

		for i := 2; i <= iter; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := 0; j < hashLen; j++ {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}
