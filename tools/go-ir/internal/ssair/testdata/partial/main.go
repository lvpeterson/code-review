package partial

import (
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// Search reaches a library that is not available (gorm) and one that is (gin).
func Search(c *gin.Context, db *gorm.DB) {
	name := c.Param("name")
	db.Where("name = '" + name + "'")
}
