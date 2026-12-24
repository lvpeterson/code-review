package handlers

import (
	"encoding/json"
	"io"
	"net/http"
	"os/exec"

	"example.test/taint_boundary/lim"
	"example.test/taint_boundary/models"
	"example.test/taint_boundary/repo"
)

// Analysed by the helper: the callers bind a harmless type and a response body.

func pick(s string) string { return lim.Current() }

func Pick(w http.ResponseWriter, r *http.Request) {
	exec.Command("sh", "-c", pick(r.FormValue("k"))).Run()
}

func Safe(w http.ResponseWriter, r *http.Request) {
	var s models.Safe
	json.NewDecoder(r.Body).Decode(&s)
	repo.SaveT(&s)
}

func Relay(w http.ResponseWriter, r *http.Request) {
	resp, _ := http.Get("https://example.test/feed")
	b, _ := io.ReadAll(resp.Body)
	repo.Fetch(string(b))
}
