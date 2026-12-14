package main

import "github.com/labstack/echo/v4"

func main() {
	e := echo.New()
	e.GET("/health", health)
	api := e.Group("/api", requireAuth)
	api.GET("/orders/:id", getOrder)
	_ = e.Start(":8080")
}
