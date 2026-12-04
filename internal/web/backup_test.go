package web

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestBackupCrypto(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	for _, n := range []int{0, 1, 64 << 10, 64<<10 + 1, 300 << 10} {
		plain := make([]byte, n)
		rand.Read(plain)
		var enc, dec bytes.Buffer
		if err := encryptStream(key, &enc, bytes.NewReader(plain)); err != nil {
			t.Fatal(err)
		}
		ct := enc.Bytes()
		if err := decryptStream(key, &dec, bytes.NewReader(ct)); err != nil || !bytes.Equal(dec.Bytes(), plain) {
			t.Fatalf("size %d: round trip failed: %v", n, err)
		}
		// Truncating at a chunk boundary or flipping a bit must be detected.
		bad := bytes.Clone(ct)
		bad[len(bad)-1] ^= 1
		if decryptStream(key, &bytes.Buffer{}, bytes.NewReader(bad)) == nil {
			t.Fatalf("size %d: tampering not detected", n)
		}
		if n > 64<<10 && decryptStream(key, &bytes.Buffer{}, bytes.NewReader(ct[:len(bkMagic)+7+(64<<10)+16])) == nil {
			t.Fatalf("size %d: truncation not detected", n)
		}
	}
}
