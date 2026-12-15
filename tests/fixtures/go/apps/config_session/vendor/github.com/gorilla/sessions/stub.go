// Package sessions is a signature-only stand-in for the fixture.
package sessions

type Options struct {
	Path     string
	MaxAge   int
	Secure   bool
	HttpOnly bool
}

type CookieStore struct{ Options *Options }

func NewCookieStore(keyPairs ...[]byte) *CookieStore { return &CookieStore{} }
