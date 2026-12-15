package main

import (
	"crypto/aes"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"net/http"

	oldjwt "github.com/dgrijalva/jwt-go"
	jwt "github.com/golang-jwt/jwt/v5"
)

const apiKey = "abc123"

const skip = true

var signingKey = []byte("k1")

var rotated = []byte("k2")

func rotate() { rotated = []byte("k3") }

func tlsShapes() {
	_ = &tls.Config{InsecureSkipVerify: skip, MinVersion: tls.VersionTLS10}
	cfg := &tls.Config{}
	cfg.InsecureSkipVerify = true
	_ = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	_ = cfg
}

func keys() {
	aes.NewCipher(signingKey)
	aes.NewCipher(rotated)
}

func errors(w http.ResponseWriter, r *http.Request) {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	if _, err := rand.Read(b); err != nil {
		http.Error(w, fmt.Sprintf("%v", err), 500)
		http.Error(w, err.Error(), 500)
	}
}

func tokens(raw string) {
	key := loadKey()
	jwt.Parse(raw, func(t *jwt.Token) (any, error) { return key, nil })
	oldjwt.Parse(raw, nil)
	dbPassword := "hunter2"
	_ = dbPassword
	token, expected := raw, loadKey()
	if token == string(expected) {
		return
	}
	_ = map[string]string{"password": "x"}
}

func loadKey() []byte { return nil }

func main() {}
