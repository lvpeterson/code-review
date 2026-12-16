package main

import (
	"io"
	"net/http"

	"github.com/gin-gonic/gin"
	ginSwagger "github.com/swaggo/gin-swagger"
)

func requireAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetHeader("Authorization") == "" {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}

func ginUpload(c *gin.Context) {
	body, _ := io.ReadAll(c.Request.Body)
	c.String(200, string(body))
}

func ginApp() *gin.Engine {
	r := gin.New()
	r.MaxMultipartMemory = 64 << 20
	r.POST("/gin/upload", ginUpload)
	r.GET("/swagger/*any", ginSwagger.WrapHandler(http.NotFoundHandler()))
	r.StaticFile("/swagger.json", "./docs/swagger.json")
	admin := r.Group("/admin")
	admin.Use(requireAuth())
	admin.GET("/swagger/*any", ginSwagger.WrapHandler(http.NotFoundHandler()))
	admin.POST("/stats", ginUpload)
	return r
}
