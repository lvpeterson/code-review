// Package echoapp: echo handlers. Vuln* must be reported, Safe* must not.
package echoapp

import (
	"database/sql"

	"github.com/labstack/echo/v4"
)

var db *sql.DB

func VulnSQL(c echo.Context) error {
	q := c.QueryParam("name")
	db.Query("SELECT id FROM users WHERE name = '" + q + "'")
	return nil
}

func VulnXSS(c echo.Context) error {
	q := c.QueryParam("v")
	return c.HTML(200, q)
}

func SafeXSS(c echo.Context) error {
	q := c.QueryParam("v")
	c.Response().Header().Set("Content-Type", "text/plain; charset=utf-8")
	return c.String(200, q)
}

func VulnRedirect(c echo.Context) error {
	q := c.QueryParam("next")
	return c.Redirect(302, q)
}

func SafeRedirect(c echo.Context) error {
	q := c.QueryParam("next")
	c.Response().Header().Set("X-Next", q)
	return c.Redirect(302, "/home")
}
