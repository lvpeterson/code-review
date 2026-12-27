// Package gin is a signature-only stand-in for the fixture.
package gin

import "net/http"

type HandlerFunc func(*Context)

type Context struct {
	Request *http.Request
	Writer  http.ResponseWriter
}

func (c *Context) String(code int, format string, v ...any) {}
func (c *Context) Next()                                    {}
func (c *Context) GetHeader(key string) string              { return "" }
func (c *Context) AbortWithStatus(code int)                 {}

type IRoutes interface {
	Use(...HandlerFunc) IRoutes
	GET(string, ...HandlerFunc) IRoutes
	POST(string, ...HandlerFunc) IRoutes
	StaticFile(string, string) IRoutes
}

type RouterGroup struct {
	Handlers []HandlerFunc
	basePath string
}

func (g *RouterGroup) Use(m ...HandlerFunc) IRoutes            { return g }
func (g *RouterGroup) GET(p string, h ...HandlerFunc) IRoutes  { return g }
func (g *RouterGroup) POST(p string, h ...HandlerFunc) IRoutes { return g }
func (g *RouterGroup) StaticFile(p, f string) IRoutes          { return g }
func (g *RouterGroup) Group(p string, h ...HandlerFunc) *RouterGroup {
	return &RouterGroup{}
}

type Engine struct {
	RouterGroup
	MaxMultipartMemory int64
}

func New() *Engine { return &Engine{} }
