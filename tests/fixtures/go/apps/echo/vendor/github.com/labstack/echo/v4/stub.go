package echo

import "net/http"

type Context interface {
	Param(name string) string
	JSON(code int, i any) error
	String(code int, s string) error
	NoContent(code int) error
	Request() *http.Request
}

type HandlerFunc func(c Context) error

type MiddlewareFunc func(next HandlerFunc) HandlerFunc

type Group struct{ prefix string }

func (g *Group) Use(m ...MiddlewareFunc)                           {}
func (g *Group) GET(p string, h HandlerFunc, m ...MiddlewareFunc)  {}
func (g *Group) POST(p string, h HandlerFunc, m ...MiddlewareFunc) {}

type Echo struct{}

func New() *Echo { return &Echo{} }

func (e *Echo) Use(m ...MiddlewareFunc)                           {}
func (e *Echo) Group(p string, m ...MiddlewareFunc) *Group        { return &Group{prefix: p} }
func (e *Echo) GET(p string, h HandlerFunc, m ...MiddlewareFunc)  {}
func (e *Echo) POST(p string, h HandlerFunc, m ...MiddlewareFunc) {}
func (e *Echo) Start(addr string) error                           { return nil }

type HTTPError struct{ Code int }

func (e *HTTPError) Error() string { return "" }

func NewHTTPError(code int, message ...any) *HTTPError { return &HTTPError{Code: code} }

func (e *Echo) Pre(m ...MiddlewareFunc) {}
