package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"
)

const skip = true

func main() {}

func tlsClients(verify bool, minVersion uint16, suites []uint16) {
	_ = &tls.Config{InsecureSkipVerify: true}
	_ = &tls.Config{InsecureSkipVerify: skip}
	_ = &tls.Config{InsecureSkipVerify: false}
	_ = &tls.Config{InsecureSkipVerify: !verify}
	c := &tls.Config{}
	c.InsecureSkipVerify = true
	_ = c
	_ = &tls.Config{VerifyPeerCertificate: func(raw [][]byte, chains [][]*x509.Certificate) error { return nil }}
	_ = http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	_ = &tls.Config{MinVersion: tls.VersionTLS10}
	_ = &tls.Config{MinVersion: tls.VersionTLS12}
	_ = &tls.Config{}
	_ = &tls.Config{MinVersion: minVersion}
	_ = &tls.Config{CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA}}
	_ = &tls.Config{CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256}}
	_ = &tls.Config{CipherSuites: suites}
}

func closures() {
	a := func() {
		cfg := &tls.Config{InsecureSkipVerify: true}
		_ = cfg
	}
	b := func() {
		cfg := &tls.Config{}
		cfg.InsecureSkipVerify = false
		_ = cfg
	}
	a()
	b()
}

func ciphers(key []byte, msg []byte) {
	des.NewCipher(key)
	des.NewTripleDESCipher(key)
	rc4.NewCipher(key)
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	cipher.NewCBCEncrypter(block, []byte("0123456789abcdef"))
	cipher.NewCFBEncrypter(block, make([]byte, 16))
	iv := make([]byte, 16)
	rand.Read(iv)
	cipher.NewCBCEncrypter(block, iv)
	nonce := make([]byte, gcm.NonceSize())
	io.ReadFull(rand.Reader, nonce)
	gcm.Seal(nil, nonce, msg, nil)
	gcm.Seal(nil, []byte("000000000000"), msg, nil)
}

func ivFromCaller(block cipher.Block, iv []byte) {
	cipher.NewCBCEncrypter(block, iv)
}

func keys(bits int) {
	rsa.GenerateKey(rand.Reader, 1024)
	rsa.GenerateKey(rand.Reader, 2048)
	rsa.GenerateKey(rand.Reader, bits)
	_ = elliptic.P224()
}

func hashing(password string, n int) {
	bcrypt.GenerateFromPassword([]byte(password), 4)
	bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	bcrypt.GenerateFromPassword([]byte(password), n)
	scrypt.Key([]byte(password), nil, 16384, 8, 1, 32)
	scrypt.Key([]byte(password), nil, 32768, 8, 1, 32)
	argon2.IDKey([]byte(password), nil, 1, 4096, 1, 32)
	argon2.IDKey([]byte(password), nil, 1, 65536, 1, 32)
	sha256.Sum256([]byte(password))
	data := "payload"
	sha256.Sum256([]byte(data))
}
