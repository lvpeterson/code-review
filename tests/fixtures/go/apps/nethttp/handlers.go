package main

import (
	"fmt"
	"net/http"
)

func getOrder(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "order %s", r.PathValue("id"))
}

func health(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
}
