// Package ginapp: gin handlers. Vuln* must be reported, Safe* must not.
package ginapp

import (
	"database/sql"

	"github.com/gin-gonic/gin"
)

var db *sql.DB

func VulnSQL(c *gin.Context) {
	q := c.Query("name")
	db.Query("SELECT id FROM users WHERE name = '" + q + "'")
}

func VulnXSS(c *gin.Context) {
	q := c.Query("v")
	c.String(200, "%s", q)
}

func SafeXSS(c *gin.Context) {
	q := c.Query("v")
	c.Header("Content-Type", "text/plain; charset=utf-8")
	c.String(200, "%s", q)
}

func VulnRedirect(c *gin.Context) {
	q := c.Query("next")
	c.Redirect(302, q)
}

func SafeRedirect(c *gin.Context) {
	q := c.Query("next")
	c.Header("X-Next", q)
	c.Redirect(302, "/home")
}
