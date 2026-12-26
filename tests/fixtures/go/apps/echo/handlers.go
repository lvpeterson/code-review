package main

import (
	"net/http"

	"github.com/labstack/echo/v4"
)

func getOrder(c echo.Context) error {
	return c.JSON(http.StatusOK, map[string]string{"id": c.Param("id")})
}

func health(c echo.Context) error {
	return c.String(http.StatusOK, "ok")
}

func requireAuth(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		if c.Request().Header.Get("Authorization") == "" {
			return echo.NewHTTPError(http.StatusUnauthorized)
		}
		return next(c)
	}
}
