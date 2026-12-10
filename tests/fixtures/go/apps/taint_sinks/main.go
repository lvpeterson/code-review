package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
	"github.com/labstack/echo/v4"

	"example.test/taint_sinks/echoapp"
	"example.test/taint_sinks/fiberapp"
	"example.test/taint_sinks/ginapp"
	"example.test/taint_sinks/nethttp"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/sql", nethttp.VulnSQL)
	mux.HandleFunc("/sql-safe", nethttp.SafeSQL)
	mux.HandleFunc("/cmd", nethttp.VulnCommand)
	mux.HandleFunc("/cmd-safe", nethttp.SafeCommand)
	mux.HandleFunc("/write", nethttp.VulnWrite)
	mux.HandleFunc("/write-safe", nethttp.SafeWrite)

	g := gin.Default()
	g.GET("/g/sql", ginapp.VulnSQL)
	g.GET("/g/xss", ginapp.VulnXSS)
	g.GET("/g/xss-safe", ginapp.SafeXSS)
	g.GET("/g/redirect", ginapp.VulnRedirect)
	g.GET("/g/redirect-safe", ginapp.SafeRedirect)

	e := echo.New()
	e.GET("/e/sql", echoapp.VulnSQL)
	e.GET("/e/xss", echoapp.VulnXSS)
	e.GET("/e/xss-safe", echoapp.SafeXSS)
	e.GET("/e/redirect", echoapp.VulnRedirect)
	e.GET("/e/redirect-safe", echoapp.SafeRedirect)

	f := fiber.New()
	f.Get("/f/sql", fiberapp.VulnSQL)
	f.Get("/f/xss", fiberapp.VulnXSS)
	f.Get("/f/xss-safe", fiberapp.SafeXSS)
	f.Get("/f/redirect", fiberapp.VulnRedirect)
	f.Get("/f/redirect-safe", fiberapp.SafeRedirect)

	_ = http.ListenAndServe(":8080", mux)
}
