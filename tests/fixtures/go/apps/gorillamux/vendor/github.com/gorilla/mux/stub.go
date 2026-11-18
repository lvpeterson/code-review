package mux

import "net/http"

type MiddlewareFunc func(http.Handler) http.Handler

type Route struct{}

func (r *Route) Methods(methods ...string) *Route { return r }

type Router struct{}

func NewRouter() *Router { return &Router{} }

func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {}
func (r *Router) Use(mwf ...MiddlewareFunc)                          {}
func (r *Router) PathPrefix(tpl string) *Route                       { return &Route{} }
func (r *Router) Subrouter() *Router                                 { return &Router{} }
func (r *Router) HandleFunc(path string, f func(http.ResponseWriter, *http.Request)) *Route {
	return &Route{}
}

func Vars(r *http.Request) map[string]string { return nil }
