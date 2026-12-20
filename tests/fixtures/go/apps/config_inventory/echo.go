package main

import (
	"io"

	"github.com/gofiber/fiber/v2"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
)

func echoUpload(c echo.Context) error {
	body, _ := io.ReadAll(c.Request().Body)
	return c.String(200, string(body))
}

func echoApp() *echo.Echo {
	e := echo.New()
	e.POST("/echo/upload", echoUpload)
	g := e.Group("/limited")
	g.Use(middleware.BodyLimit("2M"))
	g.POST("/upload", echoUpload)
	return e
}

func fiberApp() *fiber.App {
	return fiber.New(fiber.Config{BodyLimit: 64 * 1024 * 1024})
}

func grpcApp() *grpc.Server {
	s := grpc.NewServer()
	reflection.Register(s)
	return s
}
