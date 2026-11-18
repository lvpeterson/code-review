package main

import "github.com/gin-gonic/gin"

func h(c *gin.Context) {}

func main() {
	r := gin.Default()
	r.GET("/a", writerReturn, h)
	r.GET("/b", abortJSON, h)
	r.GET("/c", writerThenAbort, h)
	r.GET("/d", writerOther, h)
	r.GET("/e", writerFallsOff, h)
	r.GET("/f", abortFallsOff, h)
	r.GET("/g", writerCondHelper, h)
}

// a writer without Abort does not stop the chain
func writerReturn(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.JSON(401, gin.H{"error": "no"})
		return
	}
	c.Next()
}

func abortJSON(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.AbortWithStatusJSON(401, gin.H{"error": "no"})
		return
	}
	c.Next()
}

func writerThenAbort(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.JSON(401, gin.H{"error": "no"})
		c.Abort()
		return
	}
	c.Next()
}

func writerOther(c *gin.Context) {
	if c.Request.Method == "TRACE" {
		c.JSON(403, gin.H{"error": "no"})
		return
	}
	c.Next()
}

func writerFallsOff(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.JSON(401, gin.H{"error": "no"})
	}
}

func abortFallsOff(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.AbortWithStatus(401)
	}
}

func maybeAbort(c *gin.Context) {
	if c.Request.Method == "TRACE" {
		c.AbortWithStatus(403)
	}
}

func writerCondHelper(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		maybeAbort(c)
	}
	c.Next()
}
