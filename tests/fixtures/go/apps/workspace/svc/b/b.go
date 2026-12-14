package b

import "net/http"

func World(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
}
