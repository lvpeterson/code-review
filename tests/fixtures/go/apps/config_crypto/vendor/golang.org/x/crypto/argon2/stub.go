// Package argon2 is a signature-only stand-in for the fixture.
package argon2

func IDKey(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte { return nil }

func Key(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte { return nil }
