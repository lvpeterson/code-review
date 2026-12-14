package main

import "github.com/gin-gonic/gin"

var (
	xs  = []bool{true}
	off = false
)

func h(c *gin.Context) {}

func main() {
	setupLabelled()
	setupBare()
	setupPlain()
}

// a return inside a labelled loop can skip the Use below
func setupLabelled() {
	r := gin.New()
outer: // a comment after the label must not hide the loop below
	for _, x := range xs {
		if x {
			return
		}
		continue outer
	}
	r.Use(auth)
	r.GET("/labelled", h)
}

// a return inside a bare block can skip the Use below
func setupBare() {
	r := gin.New()
	{
		if off {
			return
		}
	}
	r.Use(auth)
	r.GET("/bare", h)
}

// no early exit: the Use always runs
func setupPlain() {
	r := gin.New()
	{
		_ = r
	}
	r.Use(auth)
	r.GET("/plain", h)
}

func auth(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}
