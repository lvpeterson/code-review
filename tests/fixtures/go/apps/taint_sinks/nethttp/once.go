package nethttp

import (
	"net/http"
	"sync"
)

var once sync.Once

// VulnSQLOnce captures the request value in a closure that is given to a library function (sync.Once.Do).
func VulnSQLOnce(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("name")
	once.Do(func() {
		db.Query("SELECT id FROM users WHERE name = '" + q + "'")
	})
}

// SafeSQLOnce passes the captured value as a parameter.
func SafeSQLOnce(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("name")
	once.Do(func() {
		db.Query("SELECT id FROM users WHERE name = ?", q)
	})
}
