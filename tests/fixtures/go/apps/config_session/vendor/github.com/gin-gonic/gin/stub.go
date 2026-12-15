// Package gin is a signature-only stand-in for the fixture.
package gin

import "net/http"

type HandlerFunc func(*Context)

type Context struct {
	Request *http.Request
	Writer  http.ResponseWriter
}

func (c *Context) SetCookie(name, value string, maxAge int, path, domain string, secure, httpOnly bool) {}
func (c *Context) GetHeader(key string) string                                                           { return "" }
func (c *Context) String(code int, format string, v ...any)                                              {}

type Engine struct{}

func Default() *Engine                                         { return &Engine{} }
func (e *Engine) GET(p string, h ...HandlerFunc)               {}
func (e *Engine) Run(addr ...string) error                     { return nil }
