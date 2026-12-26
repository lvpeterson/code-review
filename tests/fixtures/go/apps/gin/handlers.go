package main

import "github.com/gin-gonic/gin"

func getOrder(c *gin.Context) {
	c.JSON(200, gin.H{"id": c.Param("id")})
}

func health(c *gin.Context) {
	c.String(200, "ok")
}

func requireAuth(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}
