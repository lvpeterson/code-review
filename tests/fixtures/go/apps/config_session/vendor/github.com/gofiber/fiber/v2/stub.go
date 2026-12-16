// Package fiber is a signature-only stand-in for the fixture.
package fiber

type Cookie struct {
	Name     string
	Value    string
	Secure   bool
	HTTPOnly bool
	SameSite string
}

type Ctx struct{}

func (c *Ctx) Cookie(cookie *Cookie) {}
