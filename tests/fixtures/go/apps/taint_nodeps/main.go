package main

import (
	"github.com/gin-gonic/gin"

	"example.test/taint_nodeps/handler"
)

func main() {
	r := gin.Default()
	h := &handler.Handler{}
	r.GET("/users", h.Search)
	_ = r.Run(":8080")
}
