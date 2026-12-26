package main

import (
	"log"
	"net/http"
)

func login(w http.ResponseWriter, r *http.Request) {
	_ = r.FormValue("user")
	w.WriteHeader(http.StatusOK)
}

func checkout(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func profile(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func getInvite(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", login)
	mux.HandleFunc("POST /checkout", checkout)
	mux.HandleFunc("POST /profile", profile)
	mux.HandleFunc("GET /invite", getInvite)
	log.Fatal(http.ListenAndServe(":8080", mux))
}
