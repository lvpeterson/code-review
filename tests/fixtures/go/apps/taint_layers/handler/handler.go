package handler

import (
	"database/sql"
	"net/http"

	"example.test/taint_layers/repository"
	"example.test/taint_layers/service"
)

// Handler serves the search endpoint.
type Handler struct {
	DB *sql.DB
}

// Search passes a request parameter to the repository directly and through
// the service layer.
func (h *Handler) Search(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	_ = repository.FindByName(h.DB, name)
	_ = service.Lookup(h.DB, name)
	w.WriteHeader(http.StatusOK)
}
