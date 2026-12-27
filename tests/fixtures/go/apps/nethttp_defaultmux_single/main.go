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

// The default mux is served only through the wrapper: protected.
func main() {
	http.HandleFunc("/a", h)
	_ = http.ListenAndServe(":80", auth(http.DefaultServeMux))
}
