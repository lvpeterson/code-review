// Package bcrypt is a signature-only stand-in for the fixture.
package bcrypt

const (
	MinCost     int = 4
	MaxCost     int = 31
	DefaultCost int = 10
)

func GenerateFromPassword(password []byte, cost int) ([]byte, error) { return nil, nil }
