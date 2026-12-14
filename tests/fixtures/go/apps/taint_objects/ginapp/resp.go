package ginapp

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"example.test/taint_objects/models"
)

// RespUser writes a stored model.
func (s *Server) RespUser(c *gin.Context) {
	var u models.User
	c.JSON(http.StatusOK, u)
}

// RespPointer writes a pointer to a stored model.
func (s *Server) RespPointer(c *gin.Context) {
	u := &models.User{}
	c.JSON(http.StatusOK, u)
}

// RespH writes a gin.H that holds a model and a list.
func (s *Server) RespH(c *gin.Context) {
	var u models.User
	var us []models.User
	c.JSON(http.StatusOK, gin.H{"user": u, "count": len(us), "users": us})
}

// RespDTO writes a DTO.
func (s *Server) RespDTO(c *gin.Context) {
	c.JSON(http.StatusOK, models.UserInput{Name: "n"})
}

// RespNested writes a struct that refers to others.
func (s *Server) RespNested(c *gin.Context) {
	c.JSON(http.StatusOK, models.Profile{})
}

// RespAny writes a value whose type this function cannot see.
func RespAny(c *gin.Context, v any) {
	c.JSON(http.StatusOK, v)
}

// RespNoStruct writes only plain values.
func (s *Server) RespNoStruct(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
