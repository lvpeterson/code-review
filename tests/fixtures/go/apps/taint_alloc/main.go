// A paging service: some handlers read a page size from the request and use it as an allocation size. The ones that bound it from above are safe; the rest are GO-RES-004.
package main

import (
	"net/http"
	"strconv"
)

const maxPage = 100

func size(r *http.Request) int {
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	return n
}

// unbounded: the request number is an allocation size
func buffer(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	buf := make([]byte, n)
	w.Write(buf)
}

// unbounded: only a lower bound is checked
func lowerOnly(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	if n < 1 {
		n = 1
	}
	w.Write(make([]byte, n*1024))
}

// unbounded: the check only logs
func logOnly(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	if n > maxPage {
		println("large page")
	}
	w.Write(make([]byte, n))
}

// safe: an early return
func early(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	if n > maxPage {
		http.Error(w, "too large", http.StatusBadRequest)
		return
	}
	w.Write(make([]byte, n))
}

// safe: a clamp
func clamped(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	if n < 1 || n > maxPage {
		n = 10
	}
	w.Write(make([]byte, n))
}

// safe: min with a constant
func minimum(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	w.Write(make([]byte, min(n, maxPage)))
}

func clamp(n int) int {
	if n > maxPage {
		return maxPage
	}
	return n
}

// safe: a clamp helper of the package
func viaHelper(w http.ResponseWriter, r *http.Request) {
	n := clamp(size(r))
	w.Write(make([]byte, n))
}

// safe: the size comes from data already in memory, not from the request value
func ofData(w http.ResponseWriter, r *http.Request) {
	items := []string{r.URL.Query().Get("a"), r.URL.Query().Get("b")}
	w.Write(make([]byte, len(items)))
}

func main() {
	http.HandleFunc("/buffer", buffer)
	http.HandleFunc("/lower", lowerOnly)
	http.HandleFunc("/log", logOnly)
	http.HandleFunc("/early", early)
	http.HandleFunc("/clamped", clamped)
	http.HandleFunc("/min", minimum)
	http.HandleFunc("/helper", viaHelper)
	http.HandleFunc("/data", ofData)
	http.ListenAndServe(":8080", nil)
}
