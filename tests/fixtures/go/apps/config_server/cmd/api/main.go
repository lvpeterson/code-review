package main

import (
	"html/template"
	"net/http"
	_ "net/http/pprof"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
)

var page = template.Must(template.New("p").Parse("<p>{{.}}</p>"))

func main() {
	r := gin.New()
	r.Use(cors.New(cors.Config{AllowAllOrigins: true, AllowCredentials: true}))
	http.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "v", Secure: true, HttpOnly: true})
		_ = page.Execute(w, "x")
	})
	srv := &http.Server{Addr: ":8081"}
	safe := &http.Server{Addr: ":8082", ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.ListenAndServe() }()
	go func() { _ = safe.ListenAndServe() }()
	c := &http.Client{}
	_, _ = c.Get("https://example.test")
	_ = http.ListenAndServe(":8080", nil)
}
