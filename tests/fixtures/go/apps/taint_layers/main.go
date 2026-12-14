package main

import (
	"net/http"

	"example.test/taint_layers/handler"
)

func main() {
	h := &handler.Handler{}
	mux := http.NewServeMux()
	mux.HandleFunc("/search", h.Search)
	_ = http.ListenAndServe(":8080", mux)
}
