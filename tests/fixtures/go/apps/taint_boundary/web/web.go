package web

import (
	"encoding/json"
	"net/http"

	"example.test/private/bus"
	"example.test/taint_boundary/models"
	"example.test/taint_boundary/repo"
)

// Limited: the import of the private package cannot be resolved, so the helper does not analyse these.

func Direct(w http.ResponseWriter, r *http.Request) {
	bus.Publish("x")
	repo.SQLDirect(r.FormValue("q"))
}

func Order(w http.ResponseWriter, r *http.Request) {
	bus.Publish("x")
	repo.OrderByID(r.PathValue("id"))
}

func Get(w http.ResponseWriter, r *http.Request) {
	bus.Publish("x")
	var u models.User
	repo.Load(r.PathValue("id"), &u)
	json.NewEncoder(w).Encode(u)
}

func Post(w http.ResponseWriter, r *http.Request) {
	bus.Publish("x")
	var u models.User
	json.NewDecoder(r.Body).Decode(&u)
	repo.Create(&u)
}
