package main

import (
	"log"
	"net/http"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /orders/{id}", getOrder)
	mux.HandleFunc("/health", health)
	mux.Handle("/admin", denyingMW(http.HandlerFunc(health)))
	mux.Handle("/public", passMW(http.HandlerFunc(health)))
	mux.Handle("/session", failOpenMW(http.HandlerFunc(health)))
	log.Fatal(http.ListenAndServe(":8080", mux))
}
