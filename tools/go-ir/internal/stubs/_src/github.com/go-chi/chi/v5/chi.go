// Declaration-only stand-in for github.com/go-chi/chi/v5, written from its
// public API. Bodies panic. Used only when the real package is absent.
package chi

import (
	"context"
	"net/http"
)

type RouteParams struct {
	Keys   []string
	Values []string
}

// Context is chi's per-request routing context.
type Context struct {
	Routes        Routes
	RoutePath     string
	RouteMethod   string
	RoutePatterns []string
	URLParams     RouteParams
}

func NewRouteContext() *Context                 { panic("stub") }
func RouteContext(ctx context.Context) *Context { panic("stub") }
func (x *Context) Reset()                       { panic("stub") }
func (x *Context) URLParam(key string) string   { panic("stub") }
func (x *Context) RoutePattern() string         { panic("stub") }

func URLParam(r *http.Request, key string) string            { panic("stub") }
func URLParamFromCtx(ctx context.Context, key string) string { panic("stub") }

var RouteCtxKey any

type Middlewares []func(http.Handler) http.Handler

type Routes interface {
	Routes() []Route
	Middlewares() Middlewares
	Match(rctx *Context, method, path string) bool
}

type Route struct {
	SubRoutes Routes
	Handlers  map[string]http.Handler
	Pattern   string
}

type Router interface {
	http.Handler
	Routes

	Use(middlewares ...func(http.Handler) http.Handler)
	With(middlewares ...func(http.Handler) http.Handler) Router
	Group(fn func(r Router)) Router
	Route(pattern string, fn func(r Router)) Router
	Mount(pattern string, h http.Handler)
	Handle(pattern string, h http.Handler)
	HandleFunc(pattern string, h http.HandlerFunc)
	Method(method, pattern string, h http.Handler)
	MethodFunc(method, pattern string, h http.HandlerFunc)
	Connect(pattern string, h http.HandlerFunc)
	Delete(pattern string, h http.HandlerFunc)
	Get(pattern string, h http.HandlerFunc)
	Head(pattern string, h http.HandlerFunc)
	Options(pattern string, h http.HandlerFunc)
	Patch(pattern string, h http.HandlerFunc)
	Post(pattern string, h http.HandlerFunc)
	Put(pattern string, h http.HandlerFunc)
	Trace(pattern string, h http.HandlerFunc)
	NotFound(h http.HandlerFunc)
	MethodNotAllowed(h http.HandlerFunc)
}

type Mux struct{}

func NewRouter() *Mux { panic("stub") }
func NewMux() *Mux    { panic("stub") }

func (mx *Mux) ServeHTTP(w http.ResponseWriter, r *http.Request)              { panic("stub") }
func (mx *Mux) Use(middlewares ...func(http.Handler) http.Handler)            { panic("stub") }
func (mx *Mux) With(middlewares ...func(http.Handler) http.Handler) Router    { panic("stub") }
func (mx *Mux) Group(fn func(r Router)) Router                                { panic("stub") }
func (mx *Mux) Route(pattern string, fn func(r Router)) Router                { panic("stub") }
func (mx *Mux) Mount(pattern string, handler http.Handler)                    { panic("stub") }
func (mx *Mux) Handle(pattern string, handler http.Handler)                   { panic("stub") }
func (mx *Mux) HandleFunc(pattern string, handlerFn http.HandlerFunc)         { panic("stub") }
func (mx *Mux) Method(method, pattern string, handler http.Handler)           { panic("stub") }
func (mx *Mux) MethodFunc(method, pattern string, handlerFn http.HandlerFunc) { panic("stub") }
func (mx *Mux) Connect(pattern string, handlerFn http.HandlerFunc)            { panic("stub") }
func (mx *Mux) Delete(pattern string, handlerFn http.HandlerFunc)             { panic("stub") }
func (mx *Mux) Get(pattern string, handlerFn http.HandlerFunc)                { panic("stub") }
func (mx *Mux) Head(pattern string, handlerFn http.HandlerFunc)               { panic("stub") }
func (mx *Mux) Options(pattern string, handlerFn http.HandlerFunc)            { panic("stub") }
func (mx *Mux) Patch(pattern string, handlerFn http.HandlerFunc)              { panic("stub") }
func (mx *Mux) Post(pattern string, handlerFn http.HandlerFunc)               { panic("stub") }
func (mx *Mux) Put(pattern string, handlerFn http.HandlerFunc)                { panic("stub") }
func (mx *Mux) Trace(pattern string, handlerFn http.HandlerFunc)              { panic("stub") }
func (mx *Mux) NotFound(handlerFn http.HandlerFunc)                           { panic("stub") }
func (mx *Mux) MethodNotAllowed(handlerFn http.HandlerFunc)                   { panic("stub") }
func (mx *Mux) Routes() []Route                                               { panic("stub") }
func (mx *Mux) Middlewares() Middlewares                                      { panic("stub") }
func (mx *Mux) Match(rctx *Context, method, path string) bool                 { panic("stub") }
