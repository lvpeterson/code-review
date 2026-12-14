package nethttp

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"

	"gorm.io/gorm"

	"example.test/taint_objects/models"
)

type ctxKey struct{}

// NetEarly writes the object on one path before its check.
func NetEarly(w http.ResponseWriter, r *http.Request, db *gorm.DB) {
	uid, _ := r.Context().Value("uid").(string)
	var u models.User
	db.First(&u, r.PathValue("id"))
	if r.URL.Query().Get("raw") != "" {
		_ = json.NewEncoder(w).Encode(u)
		return
	}
	if u.OwnerID != uid {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	_ = json.NewEncoder(w).Encode(u)
}

// CtxRide lets the identity ride in the context of the query only.
func CtxRide(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	uid, _ := r.Context().Value("uid").(string)
	ctx := context.WithValue(r.Context(), ctxKey{}, uid)
	var name string
	_ = db.QueryRowContext(ctx, "SELECT name FROM docs WHERE id = ?", r.PathValue("id")).Scan(&name)
	_, _ = w.Write([]byte(name))
}

// ExecEditor writes the identity as a value of the update, not in its filter.
func ExecEditor(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	uid, _ := r.Context().Value("uid").(string)
	_, _ = db.Exec("UPDATE docs SET editor = ? WHERE id = ?", uid, r.PathValue("id"))
	w.WriteHeader(http.StatusNoContent)
}

// SQLQuery filters on the owner in the WHERE clause.
func SQLQuery(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	uid, _ := r.Context().Value("uid").(string)
	var name string
	_ = db.QueryRow("SELECT name FROM docs WHERE id = ? AND owner = ?", r.PathValue("id"), uid).Scan(&name)
	_, _ = w.Write([]byte(name))
}

// SQLOr has the owner in an OR: the filter does not bind the id to the caller.
func SQLOr(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	uid, _ := r.Context().Value("uid").(string)
	var name string
	_ = db.QueryRow("SELECT name FROM docs WHERE id = ? OR owner = ?", r.PathValue("id"), uid).Scan(&name)
	_, _ = w.Write([]byte(name))
}
