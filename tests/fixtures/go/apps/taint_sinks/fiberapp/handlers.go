// Package fiberapp: fiber handlers. Vuln* must be reported, Safe* must not.
package fiberapp

import (
	"database/sql"

	"github.com/gofiber/fiber/v2"
)

var db *sql.DB

func VulnSQL(c *fiber.Ctx) error {
	q := c.Query("name")
	db.Query("SELECT id FROM users WHERE name = '" + q + "'")
	return nil
}

func VulnXSS(c *fiber.Ctx) error {
	q := c.Query("v")
	return c.SendString(q)
}

func SafeXSS(c *fiber.Ctx) error {
	q := c.Query("v")
	c.Set("Content-Type", "text/plain; charset=utf-8")
	return c.SendString(q)
}

func VulnRedirect(c *fiber.Ctx) error {
	q := c.Query("next")
	return c.Redirect(q)
}

func SafeRedirect(c *fiber.Ctx) error {
	q := c.Query("next")
	c.Set("X-Next", q)
	return c.Redirect("/home")
}
