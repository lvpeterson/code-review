// Package ginapp holds the gin handlers of the taint_objects fixture: one handler per identity case.
package ginapp

import (
	"log"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"example.test/taint_objects/models"
)

// Server holds the database handle.
type Server struct{ DB *gorm.DB }

// QueryOwner puts the caller's identity into the same query as the id.
func (s *Server) QueryOwner(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.Where("id = ? AND owner_id = ?", c.Param("id"), uid).First(&u)
	c.JSON(http.StatusOK, u)
}

// QueryChainForward adds the identity in a later call of the same chain.
func (s *Server) QueryChainForward(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.Where("id = ?", c.Param("id")).Where("owner_id = ?", uid).First(&u)
	c.JSON(http.StatusOK, u)
}

// QueryChainBack adds the identity in an earlier call of the same chain.
func (s *Server) QueryChainBack(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.Where("owner_id = ?", uid).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

// QueryOr puts the identity in an Or: that proves nothing about the id.
func (s *Server) QueryOr(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.Where("owner_id = ?", uid).Or("id = ?", c.Param("id")).First(&u)
	c.JSON(http.StatusOK, u)
}

// CompareRead checks the owner after the load and before the response.
func (s *Server) CompareRead(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	if err := s.DB.First(&u, c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	if u.OwnerID != uid {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	c.JSON(http.StatusOK, u)
}

// CompareDelete checks the owner before the delete.
func (s *Server) CompareDelete(c *gin.Context) {
	uid := c.GetString("uid")
	id := c.Param("id")
	var u models.User
	s.DB.First(&u, id)
	if u.OwnerID != uid {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	s.DB.Delete(&u, id)
	c.JSON(http.StatusOK, gin.H{"deleted": id})
}

// LogOnly compares but only logs the mismatch.
func (s *Server) LogOnly(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.First(&u, c.Param("id"))
	if u.OwnerID != uid {
		log.Println("owner mismatch")
	}
	c.JSON(http.StatusOK, u)
}

// AfterResponse compares after the object went out.
func (s *Server) AfterResponse(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
	if u.OwnerID != uid {
		c.AbortWithStatus(http.StatusForbidden)
	}
}

// DeleteThenCompare compares after the delete.
func (s *Server) DeleteThenCompare(c *gin.Context) {
	uid := c.GetString("uid")
	id := c.Param("id")
	var u models.User
	s.DB.First(&u, id)
	s.DB.Delete(&u, id)
	if u.OwnerID != uid {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	c.Status(http.StatusNoContent)
}

// AbortNoReturn compares and aborts but keeps going.
func (s *Server) AbortNoReturn(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.First(&u, c.Param("id"))
	if u.OwnerID != uid {
		c.AbortWithStatus(http.StatusForbidden)
	}
	c.JSON(http.StatusOK, u)
}

// NoCheck has no check at all.
func (s *Server) NoCheck(c *gin.Context) {
	var u models.User
	s.DB.First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

// CheckViaCall asks a helper whose answer decides the branch.
func (s *Server) CheckViaCall(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.First(&u, c.Param("id"))
	if !allowed(uid, u.OwnerID) {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	c.JSON(http.StatusOK, u)
}

func allowed(uid, owner string) bool { return uid == owner || owner == "public" }

func show(c *gin.Context, db *gorm.DB, id string) {
	var u models.User
	db.First(&u, id)
	c.JSON(http.StatusOK, u)
}

// CallerChecked checks the id against the identity before it calls the helper.
func (s *Server) CallerChecked(c *gin.Context) {
	id := c.Param("id")
	if id != c.GetString("uid") {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	show(c, s.DB, id)
}

// CallerUnchecked calls the same helper without a check.
func (s *Server) CallerUnchecked(c *gin.Context) {
	show(c, s.DB, c.Param("id"))
}

// AtoiID still flows once the id is a number.
func (s *Server) AtoiID(c *gin.Context) {
	n, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	var u models.User
	s.DB.First(&u, n)
	c.JSON(http.StatusOK, u)
}

// NotIDs reads values whose names are not ids: no object_id flow, except user_id.
func (s *Server) NotIDs(c *gin.Context) {
	var us []models.User
	s.DB.Where("width = ?", c.Query("width")).Find(&us)
	s.DB.Where("valid = ?", c.Query("valid")).Find(&us)
	s.DB.Where("user_id = ?", c.Query("user_id")).Find(&us)
	c.JSON(http.StatusOK, us)
}

// BoundFields reads ids from a bound struct.
func (s *Server) BoundFields(c *gin.Context) {
	var in struct {
		Width  int    `json:"width"`
		UserID string `json:"user_id"`
	}
	_ = c.ShouldBindJSON(&in)
	var us []models.User
	s.DB.Where("width = ?", in.Width).Find(&us)
	s.DB.Where("user_id = ?", in.UserID).Find(&us)
	c.JSON(http.StatusOK, us)
}
