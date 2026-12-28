package main

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"database/sql"
	"math/rand"
	"os"

	jwt "github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/chacha20poly1305"
)

const dbPassword = "fx-db-pass-01"
const defaultPassword = "changeme"
const passwordField = "password"

var jwtSigningKey = []byte("fx-jwt-key-0001")
var sessionKey = os.Getenv("SESSION_KEY")

type creds struct {
	Password string
	Host     string
}

var seeded = creds{Password: "fx-struct-pass", Host: "localhost"}
var users = map[string]string{"password": "fx-map-pass"}

func main() {}

func hashes(password string, data []byte) {
	_ = md5.Sum([]byte(password))
	etag := sha1.Sum(data)
	_ = etag
	sum := md5.Sum(data)
	_ = sum
}

func newToken() int {
	return rand.Intn(1000)
}

func shuffleCards(c []int) {
	rand.Shuffle(len(c), func(i, j int) { c[i], c[j] = c[j], c[i] })
}

func ids() int {
	userID := rand.Int()
	return userID
}

func keys(key []byte) {
	_, _ = aes.NewCipher([]byte("fx-aes-key-00001"))
	_, _ = aes.NewCipher(key)
	_, _ = aes.NewCipher([]byte(os.Getenv("K")))
	_ = hmac.New(sha256.New, jwtSigningKey)
	_, _ = chacha20poly1305.New([]byte("fx-chacha-key-00000000000000000"))
	t := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{})
	_, _ = t.SignedString([]byte("fx-jwt-literal"))
	_, _ = t.SignedString(key)
}

func dsns() {
	_, _ = sql.Open("postgres", "postgres://app:fx-dsn-pass@db/x")
	_, _ = sql.Open("postgres", "postgres://app@db/x")
	_, _ = sql.Open("postgres", os.Getenv("DSN"))
	password := "fx-local-pass"
	_ = password
}

func localKeys() {
	key := []byte("fx-local-key-001")
	_, _ = aes.NewCipher(key)
	raw := "fx-local-key-002"
	_ = hmac.New(sha256.New, []byte(raw))
	t := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{})
	_, _ = t.SignedString(key)
	moved := []byte("fx-local-key-003")
	moved = []byte(os.Getenv("K"))
	_, _ = aes.NewCipher(moved)
}
