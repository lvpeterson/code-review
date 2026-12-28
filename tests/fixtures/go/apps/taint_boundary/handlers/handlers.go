package handlers

import (
	"net/http"
	"os/exec"

	"example.test/taint_boundary/lim"
)

// Analysed by the helper; the callee lim.Current is limited.

func Current(w http.ResponseWriter, r *http.Request) {
	exec.Command("sh", "-c", lim.Current()).Run()
}

// Analysed by the helper, with a proven flow of its own.

func Proven(w http.ResponseWriter, r *http.Request) {
	exec.Command("sh", "-c", r.FormValue("q")).Run()
}
