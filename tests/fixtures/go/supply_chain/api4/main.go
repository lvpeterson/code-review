package main

import (
	"strconv"

	"github.com/gin-gonic/gin"
)

// The page size from the request is an allocation size with no upper bound (GO-RES-004). gin routes are API routes.
func buffer(c *gin.Context) {
	n, _ := strconv.Atoi(c.Query("n"))
	buf := make([]byte, n)
	c.Data(200, "application/octet-stream", buf)
}

func main() {
	r := gin.Default()
	r.GET("/buffer", buffer)
	r.Run(":8080")
}
