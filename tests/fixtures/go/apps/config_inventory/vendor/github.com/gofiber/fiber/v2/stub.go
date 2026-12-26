// Package fiber is a signature-only stand-in for the fixture.
package fiber

type Config struct {
	BodyLimit int
}

type App struct{}

func New(c ...Config) *App { return &App{} }
