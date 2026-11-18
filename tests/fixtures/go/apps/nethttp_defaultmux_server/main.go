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

// A server literal with no Handler serves the default mux bare, next to a wrapped nil.
func main() {
	http.HandleFunc("/a", h)
	srv := &http.Server{Addr: ":81"}
	go srv.ListenAndServe()
	_ = http.ListenAndServe(":80", auth(nil))
}
