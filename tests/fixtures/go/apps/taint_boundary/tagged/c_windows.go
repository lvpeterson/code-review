package tagged

import (
	"net/http"
	"os/exec"
)

// Only a package variable: no declaration, but still a file the helper did not load.

var RunVar = func(w http.ResponseWriter, r *http.Request) {
	exec.Command("cmd", "/c", r.FormValue("q")).Run()
}
