// Package jwt is a signature-only stand-in for the fixture.
package jwt

type SigningMethod interface{ Alg() string }

type signingMethod struct{}

func (signingMethod) Alg() string { return "HS256" }

var SigningMethodHS256 SigningMethod = signingMethod{}

type unsafeNone string

const UnsafeAllowNoneSignatureType unsafeNone = "none location"

type Claims interface{}
type MapClaims map[string]any
type RegisteredClaims struct{ Subject string }

type Token struct{ Method SigningMethod }
type Keyfunc func(*Token) (interface{}, error)
type ParserOption func(*Parser)
type Parser struct{}

func NewWithClaims(method SigningMethod, claims Claims) *Token { return &Token{Method: method} }
func (t *Token) SignedString(key interface{}) (string, error)  { return "", nil }

func Parse(s string, kf Keyfunc, opts ...ParserOption) (*Token, error)                  { return nil, nil }
func ParseWithClaims(s string, c Claims, kf Keyfunc, opts ...ParserOption) (*Token, error) { return nil, nil }
func WithValidMethods(m []string) ParserOption                                           { return nil }
func WithExpirationRequired() ParserOption                                               { return nil }
func NewParser(opts ...ParserOption) *Parser                                             { return &Parser{} }

func (p *Parser) Parse(s string, kf Keyfunc) (*Token, error) { return nil, nil }
func (p *Parser) ParseUnverified(s string, c Claims) (*Token, []string, error) {
	return nil, nil, nil
}
