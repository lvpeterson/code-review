package main

import "net/http"

var cfg struct{ Auth bool }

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

// The server's Handler is only set under a flag: without it the server serves the
// default mux bare, so the wrapper on the second server protects nothing.
func main() {
	http.HandleFunc("/a", h)
	srv := &http.Server{Addr: ":81"}
	if cfg.Auth {
		srv.Handler = auth(http.DefaultServeMux)
	}
	go srv.ListenAndServe()
	_ = http.ListenAndServe(":80", auth(http.DefaultServeMux))
}
