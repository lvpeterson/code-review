package main

import "github.com/gofiber/fiber/v2"

func main() {
	app := fiber.New()
	app.Get("/health", health)
	app.Use(requireAuth)
	app.Get("/api/orders/:id", getOrder)
	_ = app.Listen(":8080")
}
