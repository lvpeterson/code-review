package main

import (
	"net/http"

	"github.com/gorilla/mux"
)

func main() {
	r := mux.NewRouter()
	r.HandleFunc("/health", health).Methods("GET")
	api := r.PathPrefix("/api").Subrouter()
	api.Use(requireAuth)
	api.HandleFunc("/orders/{id}", getOrder).Methods("GET")
	_ = http.ListenAndServe(":8080", r)
}
