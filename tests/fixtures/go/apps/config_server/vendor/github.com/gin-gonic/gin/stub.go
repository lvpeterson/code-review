// Package gin is a signature-only stand-in for the fixture.
package gin

const (
	DebugMode   = "debug"
	ReleaseMode = "release"
	TestMode    = "test"
)

type Context struct{}

type HandlerFunc func(*Context)

type Engine struct{}

func SetMode(value string)            {}
func New() *Engine                    { return &Engine{} }
func Default() *Engine                { return &Engine{} }
func (e *Engine) Use(h ...HandlerFunc) {}
func (e *Engine) Run(addr ...string) error { return nil }
