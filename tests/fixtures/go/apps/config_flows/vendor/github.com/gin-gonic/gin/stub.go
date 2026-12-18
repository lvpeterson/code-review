// Package gin is a signature-only stand-in for the fixture.
package gin

import "net/http"

type H map[string]any

type HandlerFunc func(*Context)

type Context struct {
	Request *http.Request
	Writer  http.ResponseWriter
}

func (c *Context) Param(key string) string                  { return "" }
func (c *Context) JSON(code int, obj any)                   {}
func (c *Context) String(code int, format string, v ...any) {}
func (c *Context) Next()                                    {}
func (c *Context) Abort()                                   {}
func (c *Context) AbortWithStatus(code int)                 {}
func (c *Context) GetHeader(key string) string              { return "" }
func (c *Context) Cookie(name string) (string, error)       { return "", nil }
func (c *Context) PostForm(key string) string               { return "" }
func (c *Context) ShouldBind(obj any) error                 { return nil }
func (c *Context) ShouldBindJSON(obj any) error             { return nil }

type IRoutes interface {
	Use(...HandlerFunc) IRoutes
	GET(string, ...HandlerFunc) IRoutes
	POST(string, ...HandlerFunc) IRoutes
}

type RouterGroup struct {
	Handlers []HandlerFunc
	basePath string
}

func (g *RouterGroup) Use(m ...HandlerFunc) IRoutes                  { return g }
func (g *RouterGroup) Group(p string, h ...HandlerFunc) *RouterGroup { return &RouterGroup{basePath: p} }
func (g *RouterGroup) GET(p string, h ...HandlerFunc) IRoutes        { return g }
func (g *RouterGroup) POST(p string, h ...HandlerFunc) IRoutes       { return g }

type Engine struct {
	RouterGroup
}

func New() *Engine     { return &Engine{} }
func Default() *Engine { return &Engine{} }

func (e *Engine) Run(addr ...string) error { return nil }
