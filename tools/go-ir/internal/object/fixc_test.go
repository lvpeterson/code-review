package object

import (
	"os"
	"path/filepath"
	"testing"
)

// An identity that went through a call nobody can see into (a function value here) may be anything: it never
// proves that the data is checked against the caller, by a comparison or by a query condition.
func TestFixCViaUnknownIdentityProvesNothing(t *testing.T) {
	const head = "package main\n\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n)\n\nvar db *sql.DB\nvar f func(string) string\n\n"
	const tail = "\nfunc main() { http.HandleFunc(\"/a/{id}\", H); _ = http.ListenAndServe(\":8080\", nil) }\n"
	cases := map[string]struct{ body, want string }{
		"compare_unknown": {`func H(w http.ResponseWriter, r *http.Request) {
	user, _ := r.Context().Value("user").(string)
	id := r.PathValue("id")
	if f(user) != id {
		http.Error(w, "no", 400)
		return
	}
	db.Exec("DELETE FROM t WHERE id = ?", id)
}
`, "none"},
		"query_unknown": {`func H(w http.ResponseWriter, r *http.Request) {
	user, _ := r.Context().Value("user").(string)
	db.Exec("DELETE FROM t WHERE id = ? AND owner = ?", r.PathValue("id"), f(user))
}
`, "none"},
		// controls: the same shapes with the identity itself prove it
		"compare_direct": {`func H(w http.ResponseWriter, r *http.Request) {
	user, _ := r.Context().Value("user").(string)
	id := r.PathValue("id")
	if user != id {
		http.Error(w, "no", 400)
		return
	}
	db.Exec("DELETE FROM t WHERE id = ?", id)
}
`, "compare"},
		"query_direct": {`func H(w http.ResponseWriter, r *http.Request) {
	user, _ := r.Context().Value("user").(string)
	db.Exec("DELETE FROM t WHERE id = ? AND owner = ?", r.PathValue("id"), user)
}
`, "query"},
	}
	for name, c := range cases {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.test/idu\n\ngo 1.26\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(head+c.body+tail), 0o644); err != nil {
			t.Fatal(err)
		}
		got := "<no flow>"
		for _, fl := range runDir(t, dir).res.Flows {
			if fl.Class == "object_id" && fl.Identity != nil {
				got = *fl.Identity
			}
		}
		if got != c.want {
			t.Errorf("%s: identity = %s, want %s", name, got, c.want)
		}
	}
}
