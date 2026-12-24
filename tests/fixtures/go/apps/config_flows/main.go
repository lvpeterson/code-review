package main

import (
	"github.com/dpapathanasiou/go-recaptcha"
	"github.com/gin-gonic/gin"
	csrf "github.com/utrack/gin-csrf"
	"golang.org/x/time/rate"
)

type profileForm struct {
	Name string `form:"name"`
}

type profileJSON struct {
	Name string `json:"name"`
}

func sessionAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if _, err := c.Cookie("sid"); err != nil {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}

func tokenAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetHeader("Authorization") == "" {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}

func rateLimit() gin.HandlerFunc {
	lim := rate.NewLimiter(1, 5)
	return func(c *gin.Context) {
		if !lim.Allow() {
			c.AbortWithStatus(429)
			return
		}
		c.Next()
	}
}

func saveProfile(c *gin.Context) {
	c.JSON(200, gin.H{"name": c.PostForm("name")})
}

func saveBound(c *gin.Context) {
	var f profileForm
	if err := c.ShouldBind(&f); err != nil {
		c.AbortWithStatus(400)
		return
	}
	c.JSON(200, f)
}

func saveJSON(c *gin.Context) {
	var p profileJSON
	if err := c.ShouldBindJSON(&p); err != nil {
		c.AbortWithStatus(400)
		return
	}
	c.JSON(200, p)
}

func view(c *gin.Context) {
	c.JSON(200, gin.H{"ok": true})
}

func login(c *gin.Context) {
	c.JSON(200, gin.H{"user": c.PostForm("user")})
}

func register(c *gin.Context) {
	c.JSON(200, gin.H{"ok": true})
}

func checkout(c *gin.Context) {
	ok, _ := recaptcha.Confirm(c.PostForm("ip"), c.PostForm("token"))
	if !ok {
		c.AbortWithStatus(400)
		return
	}
	c.JSON(200, gin.H{"ok": true})
}

func resetPassword(c *gin.Context) {
	if !verifyCaptcha(c.PostForm("token")) {
		c.AbortWithStatus(400)
		return
	}
	c.JSON(200, gin.H{"ok": true})
}

func verifyCaptcha(token string) bool {
	return token != ""
}

func main() {
	r := gin.New()

	web := r.Group("/web")
	web.Use(sessionAuth())
	web.POST("/profile", saveProfile)
	web.POST("/bound", saveBound)
	web.POST("/json", saveJSON)
	web.GET("/view", view)

	safe := r.Group("/safe")
	safe.Use(sessionAuth(), csrf.Middleware(csrf.Options{Secret: "x"}))
	safe.POST("/profile", saveProfile)

	api := r.Group("/api")
	api.Use(tokenAuth())
	api.POST("/profile", saveProfile)

	r.POST("/open/profile", saveProfile)

	limited := r.Group("/limited")
	limited.Use(rateLimit())
	limited.POST("/login", login)

	r.POST("/login", login)
	r.POST("/register", register)
	r.POST("/checkout", checkout)
	r.POST("/password/reset", resetPassword)
	r.GET("/invite", view)
	r.POST("/profile", saveProfile)

	r.Run(":8080")
}
