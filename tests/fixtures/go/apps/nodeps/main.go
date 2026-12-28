package main

import "github.com/gin-gonic/gin"

func main() {
	r := gin.Default()
	r.GET("/health", health)
	_ = r.Run(":8080")
}

func health(c *gin.Context) {
	c.String(200, "ok")
}
