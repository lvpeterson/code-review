// Package nethttp holds net/http handlers of the taint_objects fixture.
package nethttp

import (
	"database/sql"
	"encoding/json"
	"net/http"

	"gorm.io/gorm"

	"example.test/taint_objects/models"
)

// Store is a repository whose implementation is not part of the module.
type Store interface {
	GetUser(id string) (*models.User, error)
	Gettext(id string) string
	Reader(id string) string
}

// ShowByName calls a repository function that has no body: matched by its name.
func ShowByName(w http.ResponseWriter, r *http.Request, st Store) {
	u, _ := st.GetUser(r.PathValue("id"))
	_ = json.NewEncoder(w).Encode(u)
}

// ShowOtherNames calls functions whose names only start like a repository call.
func ShowOtherNames(w http.ResponseWriter, r *http.Request, st Store) {
	_, _ = w.Write([]byte(st.Gettext(r.PathValue("id")) + st.Reader(r.PathValue("id"))))
}

type orders interface {
	GetOrder(id string) (string, error)
}

type sqlOrders struct{ db *sql.DB }

func (o *sqlOrders) GetOrder(id string) (string, error) {
	var name string
	err := o.db.QueryRow("SELECT name FROM orders WHERE id = ?", id).Scan(&name)
	return name, err
}

// ShowFollowed calls a repository the module implements: followed, not matched by name.
func ShowFollowed(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	var o orders = &sqlOrders{db: db}
	name, _ := o.GetOrder(r.PathValue("id"))
	_, _ = w.Write([]byte(name))
}

// DecodeSave decodes the body into a model and saves it whole.
func DecodeSave(w http.ResponseWriter, r *http.Request, db *gorm.DB) {
	var u models.User
	if err := json.NewDecoder(r.Body).Decode(&u); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	db.Save(&u)
	w.WriteHeader(http.StatusNoContent)
}
