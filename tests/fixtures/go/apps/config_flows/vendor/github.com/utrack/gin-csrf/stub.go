// Package csrf is a signature-only stand-in for the fixture.
package csrf

import "github.com/gin-gonic/gin"

type Options struct {
	Secret string
}

func Middleware(o Options) gin.HandlerFunc { return func(*gin.Context) {} }
