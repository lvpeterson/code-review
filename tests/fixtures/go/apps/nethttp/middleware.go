package main

import "net/http"

type token struct{ Valid bool }

func parseToken(raw string) (*token, error) { return &token{Valid: raw != ""}, nil }

// denyingMW rejects a request without an Authorization header.
func denyingMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "no", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// passMW only logs.
func passMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		println(r.URL.Path)
		next.ServeHTTP(w, r)
	})
}

// failOpenMW lets the request through when the token does not parse.
func failOpenMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, err := parseToken(r.Header.Get("Authorization"))
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		if !tok.Valid {
			http.Error(w, "x", 403)
			return
		}
		next.ServeHTTP(w, r)
	})
}
