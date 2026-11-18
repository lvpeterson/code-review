package main

import "github.com/gin-gonic/gin"

func setupRoutes(r *gin.Engine) {
	r.GET("/health", health)
	api := r.Group("/api")
	api.Use(requireAuth)
	api.GET("/orders/:id", getOrder)
}
