// Package chacha20poly1305 is a signature-only stand-in for the fixture.
package chacha20poly1305

import "crypto/cipher"

func New(key []byte) (cipher.AEAD, error) { return nil, nil }
