package main

import (
	"encoding/json"
	_ "expvar"
	"io"
	"net/http"
	_ "net/http/pprof"

	httpSwagger "github.com/swaggo/http-swagger"
)

var handlers = map[string]http.Handler{}

func debugInfo(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }

func users(w http.ResponseWriter, r *http.Request) { w.Write([]byte("[]")) }

func lookup(w http.ResponseWriter, r *http.Request) { w.Write([]byte(r.URL.Path)) }

func upload(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	w.Write(body)
}

func uploadLimited(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	body, _ := io.ReadAll(r.Body)
	w.Write(body)
}

func decode(w http.ResponseWriter, r *http.Request) {
	var v map[string]any
	json.NewDecoder(r.Body).Decode(&v)
}

func multipart(w http.ResponseWriter, r *http.Request) {
	r.ParseMultipartForm(64 << 20)
}

func multipartSmall(w http.ResponseWriter, r *http.Request) {
	r.ParseMultipartForm(1 << 20)
}

func readAll(r *http.Request) []byte {
	b, _ := io.ReadAll(r.Body)
	return b
}

func viaHelper(w http.ResponseWriter, r *http.Request) {
	w.Write(readAll(r))
}

func routes(mux *http.ServeMux) {
	mux.HandleFunc("/debug/info", debugInfo)
	mux.Handle("/docs/", httpSwagger.Handler())
	mux.HandleFunc("/v1/users", users)
	mux.HandleFunc("/v2/users", users)
	mux.HandleFunc("/v1/legacy", users)
	mux.HandleFunc("/upload", upload)
	mux.HandleFunc("/upload-limited", uploadLimited)
	mux.HandleFunc("/decode", decode)
	mux.HandleFunc("/multipart", multipart)
	mux.HandleFunc("/multipart-small", multipartSmall)
	mux.HandleFunc("/helper", viaHelper)
	mux.HandleFunc("/lookup", lookup)
	mux.Handle("/wrapped", http.MaxBytesHandler(http.HandlerFunc(upload), 1<<20))
	mux.Handle("/opaque", handlers["opaque"])
	mux.Handle("/spec/", http.FileServer(http.Dir("docs")))
}

func main() {
	mux := http.NewServeMux()
	routes(mux)
	ginApp()
	echoApp()
	fiberApp()
	grpcApp()
	http.ListenAndServe(":8080", nil)
}
