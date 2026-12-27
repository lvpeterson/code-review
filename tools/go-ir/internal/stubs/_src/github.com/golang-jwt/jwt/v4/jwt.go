// Declaration-only stand-in for github.com/golang-jwt/jwt/v4, written from its
// public API. Bodies panic. Used only when the real package is absent.
package jwt

import "time"

type Keyfunc func(*Token) (interface{}, error)

type SigningMethod interface {
	Verify(signingString string, sig []byte, key interface{}) error
	Sign(signingString string, key interface{}) ([]byte, error)
	Alg() string
}

type SigningMethodHMAC struct{ Name string }

func (m *SigningMethodHMAC) Verify(signingString string, sig []byte, key interface{}) error {
	panic("stub")
}
func (m *SigningMethodHMAC) Sign(signingString string, key interface{}) ([]byte, error) {
	panic("stub")
}
func (m *SigningMethodHMAC) Alg() string { panic("stub") }

var (
	SigningMethodHS256 *SigningMethodHMAC
	SigningMethodHS384 *SigningMethodHMAC
	SigningMethodHS512 *SigningMethodHMAC
)

type Token struct {
	Raw       string
	Method    SigningMethod
	Header    map[string]interface{}
	Claims    Claims
	Signature string
	Valid     bool
}

func New(method SigningMethod) *Token                          { panic("stub") }
func NewWithClaims(method SigningMethod, claims Claims) *Token { panic("stub") }
func (t *Token) SignedString(key interface{}) (string, error)  { panic("stub") }

type MapClaims map[string]interface{}

func Parse(tokenString string, keyFunc Keyfunc) (*Token, error) { panic("stub") }
func ParseWithClaims(tokenString string, claims Claims, keyFunc Keyfunc) (*Token, error) {
	panic("stub")
}

type ParserOption func(*Parser)

func NewParser(options ...ParserOption) *Parser { panic("stub") }

type Parser struct {
	ValidMethods []string
}

func (p *Parser) Parse(tokenString string, keyFunc Keyfunc) (*Token, error) { panic("stub") }
func (p *Parser) ParseWithClaims(tokenString string, claims Claims, keyFunc Keyfunc) (*Token, error) {
	panic("stub")
}
func (p *Parser) ParseUnverified(tokenString string, claims Claims) (token *Token, parts []string, err error) {
	panic("stub")
}

type Claims interface {
	Valid() error
}

func (m MapClaims) Valid() error { panic("stub") }

type RegisteredClaims struct {
	Issuer  string
	Subject string
	ID      string
}

func (c RegisteredClaims) Valid() error { panic("stub") }

var _ time.Duration
