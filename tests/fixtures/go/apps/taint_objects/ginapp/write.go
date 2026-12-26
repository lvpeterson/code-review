package ginapp

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"example.test/taint_objects/models"
)

// BindSave binds the request into a model and saves it whole.
func (s *Server) BindSave(c *gin.Context) {
	var u models.User
	if err := c.ShouldBindJSON(&u); err != nil {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	s.DB.Save(&u)
	c.Status(http.StatusNoContent)
}

// BindCopy copies two fields of a DTO into the model: not a model write.
func (s *Server) BindCopy(c *gin.Context) {
	var in models.UserInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	u := models.User{Name: in.Name, Email: in.Email}
	s.DB.Create(&u)
	c.Status(http.StatusCreated)
}

// BindMapUpdates passes a whole map from the request to Updates.
func (s *Server) BindMapUpdates(c *gin.Context) {
	var m map[string]any
	if err := c.ShouldBindJSON(&m); err != nil {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	s.DB.Model(&models.User{}).Where("name = ?", "fixed").Updates(m)
	c.Status(http.StatusNoContent)
}

// BindSelect limits the columns with Select: undecided.
func (s *Server) BindSelect(c *gin.Context) {
	var u models.User
	_ = c.ShouldBindJSON(&u)
	s.DB.Select("name").Save(&u)
	c.Status(http.StatusNoContent)
}

// BindOmit limits the columns with Omit: undecided.
func (s *Server) BindOmit(c *gin.Context) {
	var u models.User
	_ = c.ShouldBindJSON(&u)
	s.DB.Omit("role").Create(&u)
	c.Status(http.StatusCreated)
}

// BindSlice saves a whole list.
func (s *Server) BindSlice(c *gin.Context) {
	var us []models.User
	_ = c.ShouldBindJSON(&us)
	s.DB.Create(&us)
	c.Status(http.StatusCreated)
}

// BindAccount saves a model that has no gorm.Model.
func (s *Server) BindAccount(c *gin.Context) {
	var a models.Account
	_ = c.ShouldBindJSON(&a)
	s.DB.Create(&a)
	c.Status(http.StatusCreated)
}

// LoadSave loads a record by id and saves it back: the record is not the request.
func (s *Server) LoadSave(c *gin.Context) {
	var u models.User
	s.DB.First(&u, c.Param("id"))
	u.Name = "renamed"
	s.DB.Save(&u)
	c.Status(http.StatusNoContent)
}

// FormMapUpdates passes the form map of the request whole.
func (s *Server) FormMapUpdates(c *gin.Context) {
	s.DB.Model(&models.User{}).Where("name = ?", "fixed").Updates(c.PostFormMap("user"))
	c.Status(http.StatusNoContent)
}
