package badrecv

import "example.test/unknown"

// T has a field of an unknown type.
type T struct {
	f unknown.X
	n int
}

// M does not touch the invalid field, but its receiver type is invalid.
func (t *T) M() int { return t.n }

// Make mentions T in its types.
func Make() *T { return &T{n: 1} }

// Plain has nothing to do with T.
func Plain() int { return 7 }

var Cfg = unknown.Load()

var Port int = unknown.Port()

const (
	One = 1
	Two = unknown.Two
	Three
)
