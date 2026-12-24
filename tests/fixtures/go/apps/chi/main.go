package main

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

func main() {
	r := chi.NewRouter()
	r.Get("/health", health)
	r.Route("/api", func(api chi.Router) {
		api.Use(requireAuth)
		api.Get("/orders/{id}", getOrder)
	})
	_ = http.ListenAndServe(":8080", r)
}
