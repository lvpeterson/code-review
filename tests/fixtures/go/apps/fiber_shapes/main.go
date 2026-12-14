package main

import "github.com/gofiber/fiber/v2"

func main() {
	app := fiber.New()
	app.Get("/pass", passOn, ok)
	app.Get("/denies", denies, ok)
	app.Post("/nonext", noNext, ok)
	app.Get("/early", earlyNil, ok)
	app.Get("/conj", presenceConj, ok)
	_ = app.Listen(":8080")
}

func ok(c *fiber.Ctx) error {
	return c.SendString("ok")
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

// denies only a present, wrong token: an absent one passes
func presenceConj(c *fiber.Ctx) error {
	if tok := c.Get("Authorization"); tok != "" && tok != "secret" {
		return c.SendStatus(401)
	}
	return c.Next()
}
