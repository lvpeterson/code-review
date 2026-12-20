// Package echo is a signature-only stand-in for the fixture.
package echo

import "net/http"

type Context interface {
	Request() *http.Request
	String(code int, s string) error
}

type HandlerFunc func(c Context) error

type MiddlewareFunc func(next HandlerFunc) HandlerFunc

type Echo struct{}

func New() *Echo { return &Echo{} }

func (e *Echo) Use(m ...MiddlewareFunc)                           {}
func (e *Echo) POST(p string, h HandlerFunc, m ...MiddlewareFunc) {}
func (e *Echo) Group(p string, m ...MiddlewareFunc) *Group        { return &Group{} }

type Group struct{}

func (g *Group) Use(m ...MiddlewareFunc)                           {}
func (g *Group) POST(p string, h HandlerFunc, m ...MiddlewareFunc) {}
