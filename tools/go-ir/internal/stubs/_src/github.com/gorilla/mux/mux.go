// Declaration-only stand-in for github.com/gorilla/mux, written from its
// public API. Bodies panic. Used only when the real package is absent.
package mux

import "net/http"

type MiddlewareFunc func(http.Handler) http.Handler

type Route struct{}

func (r *Route) Handler(handler http.Handler) *Route                           { panic("stub") }
func (r *Route) HandlerFunc(f func(http.ResponseWriter, *http.Request)) *Route { panic("stub") }
func (r *Route) Methods(methods ...string) *Route                              { panic("stub") }
func (r *Route) Path(tpl string) *Route                                        { panic("stub") }
func (r *Route) PathPrefix(tpl string) *Route                                  { panic("stub") }
func (r *Route) Name(name string) *Route                                       { panic("stub") }
func (r *Route) GetName() string                                               { panic("stub") }
func (r *Route) Host(tpl string) *Route                                        { panic("stub") }
func (r *Route) Headers(pairs ...string) *Route                                { panic("stub") }
func (r *Route) Queries(pairs ...string) *Route                                { panic("stub") }
func (r *Route) Schemes(schemes ...string) *Route                              { panic("stub") }
func (r *Route) Subrouter() *Router                                            { panic("stub") }
func (r *Route) GetPathTemplate() (string, error)                              { panic("stub") }

type Router struct {
	NotFoundHandler         http.Handler
	MethodNotAllowedHandler http.Handler
}

func NewRouter() *Router { panic("stub") }

func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) { panic("stub") }
func (r *Router) Handle(path string, handler http.Handler) *Route    { panic("stub") }
func (r *Router) HandleFunc(path string, f func(http.ResponseWriter, *http.Request)) *Route {
	panic("stub")
}
func (r *Router) Methods(methods ...string) *Route { panic("stub") }
func (r *Router) Path(tpl string) *Route           { panic("stub") }
func (r *Router) PathPrefix(tpl string) *Route     { panic("stub") }
func (r *Router) Name(name string) *Route          { panic("stub") }
func (r *Router) Host(tpl string) *Route           { panic("stub") }
func (r *Router) Headers(pairs ...string) *Route   { panic("stub") }
func (r *Router) Queries(pairs ...string) *Route   { panic("stub") }
func (r *Router) Schemes(schemes ...string) *Route { panic("stub") }
func (r *Router) NewRoute() *Route                 { panic("stub") }
func (r *Router) Use(mwf ...MiddlewareFunc)        { panic("stub") }
func (r *Router) StrictSlash(value bool) *Router   { panic("stub") }
func (r *Router) SkipClean(value bool) *Router     { panic("stub") }
func (r *Router) UseEncodedPath() *Router          { panic("stub") }
func (r *Router) Get(name string) *Route           { panic("stub") }

func Vars(r *http.Request) map[string]string { panic("stub") }
func CurrentRoute(r *http.Request) *Route    { panic("stub") }
