// Package jwt is a signature-only stand-in for the fixture.
package jwt

type SigningMethod interface{ Alg() string }

type Claims interface{}

type MapClaims map[string]any

type signingMethod struct{}

func (signingMethod) Alg() string { return "HS256" }

var SigningMethodHS256 SigningMethod = signingMethod{}

type Token struct{ Method SigningMethod }

func NewWithClaims(method SigningMethod, claims Claims) *Token { return &Token{Method: method} }

func (t *Token) SignedString(key interface{}) (string, error) { return "", nil }
