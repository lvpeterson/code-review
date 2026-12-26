package main

import "github.com/gofiber/fiber/v2"

func getOrder(c *fiber.Ctx) error {
	return c.JSON(map[string]string{"id": c.Params("id")})
}

func health(c *fiber.Ctx) error {
	return c.SendString("ok")
}

func requireAuth(c *fiber.Ctx) error {
	if c.Get("Authorization") == "" {
		return c.SendStatus(401)
	}
	return c.Next()
}
