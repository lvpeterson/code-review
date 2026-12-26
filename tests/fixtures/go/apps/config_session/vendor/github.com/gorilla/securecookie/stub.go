// Package securecookie is a signature-only stand-in for the fixture.
package securecookie

type SecureCookie struct{}

func New(hashKey, blockKey []byte) *SecureCookie { return &SecureCookie{} }
