package handler

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"example.test/taint_nodeps/repository"
)

// Handler reads a request value and passes it to the repository.
type Handler struct {
	Repo *repository.Repository
}

func (h *Handler) Search(c *gin.Context) {
	name := c.Query("name") // source
	users, err := h.Repo.FindByName(name)
	if err != nil {
		c.String(http.StatusInternalServerError, "error")
		return
	}
	c.JSON(http.StatusOK, users)
}
