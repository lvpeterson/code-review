package main

import "github.com/gin-gonic/gin"

func main() {
	r := gin.Default()
	setupRoutes(r)
	_ = r.Run(":8080")
}
