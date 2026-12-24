package main

import (
	"net/http"

	"example.test/taint_boundary/handlers"
	"example.test/taint_boundary/tagged"
	"example.test/taint_boundary/web"
)

func main() {
	http.HandleFunc("GET /direct", web.Direct)
	http.HandleFunc("GET /current", handlers.Current)
	http.HandleFunc("GET /proven", handlers.Proven)
	http.HandleFunc("GET /orders/{id}", web.Order)
	http.HandleFunc("GET /u/{id}", web.Get)
	http.HandleFunc("POST /u", web.Post)
	http.HandleFunc("GET /tagged", tagged.Run)
	http.ListenAndServe(":8080", nil)
}
