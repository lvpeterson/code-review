// Declaration-only stand-in for github.com/golang-jwt/jwt/v5, written from its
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
	Signature []byte
	Valid     bool
}

func New(method SigningMethod) *Token                          { panic("stub") }
func NewWithClaims(method SigningMethod, claims Claims) *Token { panic("stub") }
func (t *Token) SignedString(key interface{}) (string, error)  { panic("stub") }

type MapClaims map[string]interface{}

func Parse(tokenString string, keyFunc Keyfunc, options ...ParserOption) (*Token, error) {
	panic("stub")
}
func ParseWithClaims(tokenString string, claims Claims, keyFunc Keyfunc, options ...ParserOption) (*Token, error) {
	panic("stub")
}
func ParseUnverified(tokenString string, claims Claims) (token *Token, parts []string, err error) {
	panic("stub")
}

type ParserOption func(*Parser)

func WithValidMethods(methods []string) ParserOption { panic("stub") }
func WithLeeway(leeway time.Duration) ParserOption   { panic("stub") }
func NewParser(options ...ParserOption) *Parser      { panic("stub") }

type Parser struct{}

func (p *Parser) Parse(tokenString string, keyFunc Keyfunc) (*Token, error) { panic("stub") }
func (p *Parser) ParseWithClaims(tokenString string, claims Claims, keyFunc Keyfunc) (*Token, error) {
	panic("stub")
}
func (p *Parser) ParseUnverified(tokenString string, claims Claims) (token *Token, parts []string, err error) {
	panic("stub")
}

type Claims interface {
	GetExpirationTime() (*NumericDate, error)
	GetIssuer() (string, error)
	GetSubject() (string, error)
	GetAudience() (ClaimStrings, error)
}
type ClaimStrings []string
type NumericDate struct{ time.Time }

func NewNumericDate(t time.Time) *NumericDate                { panic("stub") }
func (m MapClaims) GetExpirationTime() (*NumericDate, error) { panic("stub") }
func (m MapClaims) GetIssuer() (string, error)               { panic("stub") }
func (m MapClaims) GetSubject() (string, error)              { panic("stub") }
func (m MapClaims) GetAudience() (ClaimStrings, error)       { panic("stub") }

type RegisteredClaims struct {
	Issuer    string
	Subject   string
	Audience  ClaimStrings
	ExpiresAt *NumericDate
	IssuedAt  *NumericDate
	ID        string
}

func (c RegisteredClaims) GetExpirationTime() (*NumericDate, error) { panic("stub") }
func (c RegisteredClaims) GetIssuer() (string, error)               { panic("stub") }
func (c RegisteredClaims) GetSubject() (string, error)              { panic("stub") }
func (c RegisteredClaims) GetAudience() (ClaimStrings, error)       { panic("stub") }

var _ time.Duration
