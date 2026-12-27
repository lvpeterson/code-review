package main

import (
	"crypto/rand"
	"log"
	"net/http"
	"net/http/httputil"
	"os"

	"github.com/gin-gonic/gin"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	"golang.org/x/crypto/bcrypt"
)

func work() {}

func secure() {
	buf := make([]byte, 16)
	rand.Read(buf)
	_ = os.Chmod("state", 0o600)
	if _, err := rand.Read(buf); err != nil {
		return
	}
}

func check(hash, pw []byte) bool {
	_ = bcrypt.CompareHashAndPassword(hash, pw)
	return bcrypt.CompareHashAndPassword(hash, pw) == nil
}

func leak(c *gin.Context) {
	err := os.Remove("x")
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, gin.H{"ok": true})
}

func spawn(c *gin.Context) {
	go func() {
		work()
	}()
	go func() {
		defer func() { _ = recover() }()
		work()
	}()
}

func login(c *gin.Context) {
	password := c.Request.FormValue("password")
	log.Printf("login with %s", password)
	if password == "" {
		c.AbortWithStatus(401)
		return
	}
	c.String(200, "ok")
}

func signin(c *gin.Context) {
	c.AbortWithStatus(403)
}

func guard() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetHeader("X-Key") == "" {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}

func dump(c *gin.Context) {
	b, _ := httputil.DumpRequest(c.Request, true)
	log.Printf("%s", b)
}

func ping(c echo.Context) error { return c.String(200, "pong") }

func main() {
	r := gin.New()
	r.Use(guard())
	r.POST("/signin", signin)
	r.GET("/leak", leak)
	r.GET("/spawn", spawn)
	r.POST("/login", login)
	r.GET("/dump", dump)
	safe := gin.New()
	safe.Use(gin.Recovery())
	safe.GET("/leak", leak)
	d := gin.Default()
	d.GET("/ping", leak)
	e := echo.New()
	e.Use(middleware.Recover())
	e.GET("/ping", ping)
	e2 := echo.New()
	e2.GET("/ping", ping)
	http.ListenAndServe(":8080", nil)
}
