package main

import "net/http"

func h(w http.ResponseWriter, r *http.Request) {}

func auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "no", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Package-level routes on the default mux: served bare on one server (nil handler)
// and through the wrapper on another, so the wrapper alone protects nothing.
func main() {
	http.HandleFunc("/a", h)
	http.HandleFunc("/b", h)
	go http.ListenAndServe(":81", nil)
	_ = http.ListenAndServe(":80", auth(http.DefaultServeMux))
}
