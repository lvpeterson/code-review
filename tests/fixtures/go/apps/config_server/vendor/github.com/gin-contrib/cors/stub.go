// Package cors is a signature-only stand-in for the fixture.
package cors

import "github.com/gin-gonic/gin"

type Config struct {
	AllowAllOrigins  bool
	AllowOrigins     []string
	AllowOriginFunc  func(origin string) bool
	AllowCredentials bool
}

func New(config Config) gin.HandlerFunc { return func(*gin.Context) {} }
func Default() gin.HandlerFunc           { return func(*gin.Context) {} }
