// Package echo is a signature-only stand-in for the fixture.
package echo

type Echo struct {
	Debug bool
}

func New() *Echo { return &Echo{} }
