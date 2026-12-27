package ginapp

import (
	"fmt"
	"log"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"example.test/taint_objects/models"
)

// DTO is a response struct built from fields of a stored model.
type DTO struct {
	Name string `json:"name"`
}

// ElseLog compares, but both sides only log and the object goes out after the merge.
func (s *Server) ElseLog(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.First(&u, c.Param("id"))
	if u.OwnerID == uid {
		log.Println("ok")
	} else {
		log.Println("mismatch")
	}
	c.JSON(http.StatusOK, u)
}

// ElseNoRelease compares with both sides logging; nothing is handed on afterwards, so only the shape of the
// branch tells the check is not a guard.
func (s *Server) ElseNoRelease(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.First(&u, c.Param("id"))
	if u.OwnerID == uid {
		log.Println("ok")
	} else {
		log.Println("mismatch")
	}
	c.Status(http.StatusNoContent)
}

// DTOOut answers with a struct literal built from the loaded object.
func (s *Server) DTOOut(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.First(&u, c.Param("id"))
	if u.OwnerID == uid {
		log.Println("ok")
	} else {
		log.Println("mismatch")
	}
	out := DTO{Name: u.Name}
	c.JSON(http.StatusOK, out)
}

// PtrDTO answers with a pointer to a struct literal.
func (s *Server) PtrDTO(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.First(&u, c.Param("id"))
	if u.OwnerID == uid {
		log.Println("ok")
	} else {
		log.Println("mismatch")
	}
	c.JSON(http.StatusOK, &DTO{Name: u.Name})
}

// SprintfOut answers with text made from the loaded object.
func (s *Server) SprintfOut(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.First(&u, c.Param("id"))
	if u.OwnerID == uid {
		log.Println("ok")
	} else {
		log.Println("mismatch")
	}
	c.String(http.StatusOK, fmt.Sprintf("name=%s", u.Name))
}

func loadDTO(s *Server, id, uid string) DTO {
	var u models.User
	s.DB.First(&u, id)
	if u.OwnerID == uid {
		log.Println("ok")
	} else {
		log.Println("mismatch")
	}
	return DTO{Name: u.Name}
}

// ReturnDTO gets a struct made from the object from a helper whose check only logs.
func (s *Server) ReturnDTO(c *gin.Context) {
	c.JSON(http.StatusOK, loadDTO(s, c.Param("id"), c.GetString("uid")))
}

// IDCompareDTO compares the id with the identity before the load, both sides log.
func (s *Server) IDCompareDTO(c *gin.Context) {
	id := c.Param("id")
	if id == c.GetString("uid") {
		log.Println("ok")
	} else {
		log.Println("mismatch")
	}
	var u models.User
	s.DB.First(&u, id)
	c.JSON(http.StatusOK, DTO{Name: u.Name})
}

// DTOFall compares and logs the mismatch, then falls through to a struct built from the object.
func (s *Server) DTOFall(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.First(&u, c.Param("id"))
	if u.OwnerID != uid {
		log.Println("mismatch")
	}
	c.JSON(http.StatusOK, DTO{Name: u.Name})
}

// LeakOnMismatch writes the object on the mismatch side too.
func (s *Server) LeakOnMismatch(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.First(&u, c.Param("id"))
	if u.OwnerID != uid {
		c.JSON(http.StatusForbidden, u)
		return
	}
	c.JSON(http.StatusOK, u)
}

// NestedGuard checks only when a flag is set: the equal side has a second way in.
func (s *Server) NestedGuard(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.First(&u, c.Param("id"))
	if c.Query("strict") != "" {
		if u.OwnerID != uid {
			c.AbortWithStatus(http.StatusForbidden)
			return
		}
	}
	c.JSON(http.StatusOK, u)
}

// NonDomDelete checks the owner only inside a branch, then deletes.
func (s *Server) NonDomDelete(c *gin.Context) {
	uid := c.GetString("uid")
	id := c.Param("id")
	var u models.User
	s.DB.First(&u, id)
	if c.Query("strict") != "" {
		if u.OwnerID != uid {
			c.AbortWithStatus(http.StatusForbidden)
			return
		}
	}
	s.DB.Delete(&u, id)
	c.Status(http.StatusNoContent)
}

func showAfter(c *gin.Context, db *gorm.DB, id string) {
	var u models.User
	db.First(&u, id)
	c.JSON(http.StatusOK, u)
}

// CallerAfter compares in the caller after the helper already wrote the response.
func (s *Server) CallerAfter(c *gin.Context) {
	id := c.Param("id")
	showAfter(c, s.DB, id)
	if id != c.GetString("uid") {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
}

// CompareBeforeLoad compares the zero value of the variable before the load.
func (s *Server) CompareBeforeLoad(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	if u.OwnerID != uid {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	s.DB.First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

// PhiPick compares a pointer that is the loaded object only on one path.
func (s *Server) PhiPick(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.First(&u, c.Param("id"))
	other := models.User{OwnerID: uid}
	p := &u
	if c.Query("alt") != "" {
		p = &other
	}
	if p.OwnerID != uid {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	c.JSON(http.StatusOK, u)
}

func loadChecked(db *gorm.DB, id, uid, mode string) models.User {
	var u models.User
	db.First(&u, id)
	if mode == "" {
		return u
	}
	if u.OwnerID != uid {
		return models.User{}
	}
	return u
}

// EarlyReturn gets the object from a helper that returns it before its check on one path.
func (s *Server) EarlyReturn(c *gin.Context) {
	u := loadChecked(s.DB, c.Param("id"), c.GetString("uid"), c.Query("mode"))
	c.JSON(http.StatusOK, u)
}

// OrderCompare orders the owner against the identity: that is not a check.
func (s *Server) OrderCompare(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.First(&u, c.Param("id"))
	if u.OwnerID < uid {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	c.JSON(http.StatusOK, u)
}

func fetchTwo(c *gin.Context, db *gorm.DB, id string) {
	var u models.User
	db.First(&u, id)
	c.JSON(http.StatusOK, u)
}

func viaChecked(c *gin.Context, db *gorm.DB, id string) {
	if id != c.GetString("uid") {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	fetchTwo(c, db, id)
}

func viaPlain(c *gin.Context, db *gorm.DB, id string) {
	fetchTwo(c, db, id)
}

// TwoPaths sends one id to the same load through two helpers, only one of which checks.
func (s *Server) TwoPaths(c *gin.Context) {
	id := c.Param("id")
	if c.Query("m") == "a" {
		viaChecked(c, s.DB, id)
	} else {
		viaPlain(c, s.DB, id)
	}
}

func deepSink(c *gin.Context, db *gorm.DB, id string) {
	var u models.User
	db.First(&u, id)
	c.JSON(http.StatusOK, u)
}

func deep1(c *gin.Context, db *gorm.DB, id string) { deepSink(c, db, id) }
func deep2(c *gin.Context, db *gorm.DB, id string) { deep1(c, db, id) }
func deep3(c *gin.Context, db *gorm.DB, id string) { deep2(c, db, id) }
func deep4(c *gin.Context, db *gorm.DB, id string) { deep3(c, db, id) }
func deep5(c *gin.Context, db *gorm.DB, id string) { deep4(c, db, id) }
func deep6(c *gin.Context, db *gorm.DB, id string) { deep5(c, db, id) }
func deep7(c *gin.Context, db *gorm.DB, id string) { deep6(c, db, id) }
func deep8(c *gin.Context, db *gorm.DB, id string) { deep7(c, db, id) }

// DeepPath checks the id, then reaches the load directly and through a chain longer than the analysis follows.
func (s *Server) DeepPath(c *gin.Context) {
	id := c.Param("id")
	if id != c.GetString("uid") {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	deepSink(c, s.DB, id)
	deep8(c, s.DB, id)
}

// EditorOnly writes the identity as a value of the update; the filter has only the id.
func (s *Server) EditorOnly(c *gin.Context) {
	uid := c.GetString("uid")
	s.DB.Model(&models.User{}).Where("id = ?", c.Param("id")).Update("owner_id", uid)
	c.Status(http.StatusNoContent)
}

// IDWords reads values whose names hold a whole id word, and two that only look like it.
func (s *Server) IDWords(c *gin.Context) {
	var us []models.User
	s.DB.Where("a = ?", c.Query("uid")).Find(&us)
	s.DB.Where("b = ?", c.Query("uuid")).Find(&us)
	s.DB.Where("c = ?", c.Query("ownerGuid")).Find(&us)
	s.DB.Where("d = ?", c.Query("post_ids")).Find(&us)
	s.DB.Where("e = ?", c.Query("fluid")).Find(&us)
	s.DB.Where("f = ?", c.Query("guidance")).Find(&us)
	c.JSON(http.StatusOK, us)
}

// GormOrString has the owner in an OR of the condition text.
func (s *Server) GormOrString(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.Where("id = ? OR owner_id = ?", c.Param("id"), uid).First(&u)
	c.JSON(http.StatusOK, u)
}

// OrChain has an Or call before the condition that holds both the id and the owner.
func (s *Server) OrChain(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.Or("public = ?", true).Where("id = ? AND owner_id = ?", c.Param("id"), uid).First(&u)
	c.JSON(http.StatusOK, u)
}

// NotChain has the owner only in a Not call.
func (s *Server) NotChain(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.Where("id = ?", c.Param("id")).Not("owner_id = ?", uid).First(&u)
	c.JSON(http.StatusOK, u)
}

// GormNotEqual has the identity in an inequality of the condition text.
func (s *Server) GormNotEqual(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.Where("id = ? AND owner_id <> ?", c.Param("id"), uid).First(&u)
	c.JSON(http.StatusOK, u)
}

// DTOEarly answers with a struct made from the object on one path before its check.
func (s *Server) DTOEarly(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.First(&u, c.Param("id"))
	if c.Query("brief") != "" {
		c.JSON(http.StatusOK, DTO{Name: u.Name})
		return
	}
	if u.OwnerID != uid {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	c.Status(http.StatusNoContent)
}

// WrongSide leaves on the equal side: the unequal side loads and answers.
func (s *Server) WrongSide(c *gin.Context) {
	id := c.Param("id")
	if id == c.GetString("uid") {
		c.Status(http.StatusNoContent)
		return
	}
	var u models.User
	s.DB.First(&u, id)
	_ = u
	c.Status(http.StatusOK)
}

// GormGreater has the identity in an ordering comparison.
func (s *Server) GormGreater(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.Where("id = ? AND owner_id > ?", c.Param("id"), uid).First(&u)
	c.JSON(http.StatusOK, u)
}

// SplitChain builds the query through a local variable: the owner condition is on a copy that First never uses.
func (s *Server) SplitChain(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	q := s.DB.Where("id = ?", c.Param("id"))
	_ = q.Where("owner_id = ?", uid)
	q.First(&u)
	c.JSON(http.StatusOK, u)
}

// GormExtraArg passes the identity as an argument no placeholder takes.
func (s *Server) GormExtraArg(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	s.DB.Where("id = ?", c.Param("id"), uid).First(&u)
	c.JSON(http.StatusOK, u)
}
