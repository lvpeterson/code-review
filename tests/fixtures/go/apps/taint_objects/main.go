package main

import (
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"example.test/taint_objects/ginapp"
)

func main() {
	var db *gorm.DB
	s := &ginapp.Server{DB: db}
	r := gin.Default()
	r.GET("/users/:id", s.CompareRead)
	r.GET("/owned/:id", s.QueryOwner)
	_ = r.Run(":8080")
}
