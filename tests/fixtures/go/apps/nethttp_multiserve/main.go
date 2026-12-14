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

// The same mux (and a sub-mux mounted on it) is served wrapped on one server and
// bare on another: the wrapper alone protects nothing.
func main() {
	mux := http.NewServeMux()
	sub := http.NewServeMux()
	mux.HandleFunc("/a", h)
	sub.HandleFunc("/b", h)
	mux.Handle("/sub/", sub)
	go http.ListenAndServe(":81", mux)
	srv := &http.Server{Addr: ":80", Handler: auth(mux)}
	_ = srv.ListenAndServe()

	// served only through the wrapper: protected
	only := http.NewServeMux()
	only.HandleFunc("/only", h)
	_ = http.ListenAndServe(":82", auth(only))
}
