// Package ginSwagger is a signature-only stand-in for the fixture.
package ginSwagger

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func WrapHandler(h http.Handler) gin.HandlerFunc { return func(*gin.Context) {} }
