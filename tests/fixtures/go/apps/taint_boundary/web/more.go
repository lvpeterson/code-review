package web

import (
	"encoding/json"
	"net/http"

	"example.test/private/bus"
	"example.test/taint_boundary/models"
	"example.test/taint_boundary/repo"
)

// Limited, like the others in this package.

type Env struct {
	Code int
	Data any
}

func load() any { return nil }

func Wrap(w http.ResponseWriter, r *http.Request) {
	bus.Publish("x")
	json.NewEncoder(w).Encode(Env{Code: 1, Data: load()})
}

func Bind(w http.ResponseWriter, r *http.Request) {
	bus.Publish("x")
	var u models.User
	json.NewDecoder(r.Body).Decode(&u)
	repo.SaveT(&u)
	rec := &repo.Rec{}
	rec.Save()
	repo.Fetch(r.FormValue("u"))
}
