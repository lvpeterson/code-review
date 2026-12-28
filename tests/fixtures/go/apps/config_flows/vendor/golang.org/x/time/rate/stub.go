// Package rate is a signature-only stand-in for the fixture.
package rate

type Limit float64

type Limiter struct{}

func NewLimiter(r Limit, b int) *Limiter { return &Limiter{} }

func (l *Limiter) Allow() bool { return true }
