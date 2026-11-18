package main

import "github.com/gofiber/fiber/v2"

func main() {
	app := fiber.New()
	app.Use(passOn)
	app.Use(denies)
	app.Use(noNext)
	app.Use(earlyNil)
	_ = app.Listen(":8080")
}

func passOn(c *fiber.Ctx) error {
	return c.Next()
}

func denies(c *fiber.Ctx) error {
	if c.Get("Authorization") == "" {
		return c.SendStatus(401)
	}
	return c.Next()
}

// falling off without c.Next() stops the chain
func noNext(c *fiber.Ctx) error {
	println(c.Get("X-Trace"))
	return nil
}

func earlyNil(c *fiber.Ctx) error {
	if c.Get("X-Skip") != "" {
		return nil
	}
	return c.Next()
}
