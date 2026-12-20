// Package echo is a signature-only stand-in for the fixture.
package echo

type Context interface {
	JSON(code int, i any) error
	String(code int, s string) error
}

type HandlerFunc func(c Context) error

type MiddlewareFunc func(next HandlerFunc) HandlerFunc

type Echo struct{}

func New() *Echo { return &Echo{} }

func (e *Echo) Use(m ...MiddlewareFunc)                          {}
func (e *Echo) GET(p string, h HandlerFunc, m ...MiddlewareFunc) {}
