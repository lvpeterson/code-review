package main

import "net/http"

type token struct{ Valid bool }

func parse(raw string) (*token, error) { return &token{Valid: raw != ""}, nil }

func h(w http.ResponseWriter, r *http.Request) {}

func main() {
	mux := http.NewServeMux()
	mux.Handle("/single", singlePath(http.HandlerFunc(h)))
	mux.Handle("/factory", returnsNext(http.HandlerFunc(h)))
	mux.Handle("/errfall", errNoReturn(http.HandlerFunc(h)))
	mux.Handle("/credfall", credNoReturn(http.HandlerFunc(h)))
	mux.Handle("/otherfall", otherNoReturn(http.HandlerFunc(h)))
	mux.Handle("/late", denyAfterNext(http.HandlerFunc(h)))
	mux.Handle("/maybe", viaMaybe(http.HandlerFunc(h)))
	mux.Handle("/always", viaAlways(http.HandlerFunc(h)))
	mux.Handle("/maybefall", viaMaybeFall(http.HandlerFunc(h)))
	mux.Handle("/label", labelled(http.HandlerFunc(h)))
	mux.Handle("/init", switchInit(http.HandlerFunc(h)))
	mux.Handle("/benign", benignInit(http.HandlerFunc(h)))
}

func singlePath(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "no", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// returnsNext hands the wrapped handler back unchanged on one path.
func returnsNext(next http.Handler) http.Handler {
	if next == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "no", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func errNoReturn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := parse(r.Header.Get("Authorization"))
		if err != nil {
			http.Error(w, "bad", 401)
		}
		next.ServeHTTP(w, r)
	})
}

func credNoReturn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "no", 401)
		}
		next.ServeHTTP(w, r)
	})
}

func otherNoReturn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "TRACE" {
			http.Error(w, "no", 403)
		}
		next.ServeHTTP(w, r)
	})
}

func denyAfterNext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		http.Error(w, "late", 401)
	})
}

func maybeDeny(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/x" {
		http.Error(w, "no", 403)
	}
}

func alwaysDeny(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Why", "auth")
	http.Error(w, "no", 403)
}

func viaMaybe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			maybeDeny(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func viaMaybeFall(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			maybeDeny(w, r)
		}
		next.ServeHTTP(w, r)
	})
}

func viaAlways(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			alwaysDeny(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func check(w http.ResponseWriter, r *http.Request) string {
	http.Error(w, "no", 401)
	return ""
}

func labelled(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	outer:
		for _, p := range []string{"a", "b"} {
			for range p {
				if p == "" {
					continue outer
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func switchInit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch v := check(w, r); v {
		case "":
			return
		}
		next.ServeHTTP(w, r)
	})
}

func benignInit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch v := r.Header.Get("X-Mode"); v {
		case "a":
			println(v)
		}
		next.ServeHTTP(w, r)
	})
}
