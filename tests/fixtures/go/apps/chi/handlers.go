package main

import (
	"fmt"
	"net/http"

	"github.com/go-chi/chi/v5"
)

func getOrder(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "order %s", chi.URLParam(r, "id"))
}

func health(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
