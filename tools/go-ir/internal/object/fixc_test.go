package object

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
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

// A source that is a decoded body names the field the sink argument is read from: the json tag when there is
// one, else the field name. Several fields make several flows. What is not a plain field read stays unnamed.
func TestFixCBoundFieldNames(t *testing.T) {
	const src = `package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
)

var db *sql.DB

type req struct {
	AccountID string ` + "`json:\"account_id\"`" + `
	OwnerID   string
	Note      string
	RefID     string ` + "`json:\"ref\"`" + `
	Label     string ` + "`json:\"label\"`" + `
}

func TagOther(w http.ResponseWriter, r *http.Request) {
	var q req
	json.NewDecoder(r.Body).Decode(&q)
	db.Exec("DELETE FROM a WHERE id = ?", q.RefID) // @tagother
}

func NoId(w http.ResponseWriter, r *http.Request) {
	var q req
	json.NewDecoder(r.Body).Decode(&q)
	db.Exec("DELETE FROM a WHERE id = ?", q.Label) // @noid
}

func Tagged(w http.ResponseWriter, r *http.Request) {
	var q req
	json.NewDecoder(r.Body).Decode(&q)
	db.Exec("DELETE FROM a WHERE id = ?", q.AccountID) // @tagged
}

func Plain(w http.ResponseWriter, r *http.Request) {
	var q req
	json.NewDecoder(r.Body).Decode(&q)
	db.Exec("DELETE FROM a WHERE id = ?", q.OwnerID) // @plain
}

func Both(w http.ResponseWriter, r *http.Request) {
	var q req
	json.NewDecoder(r.Body).Decode(&q)
	db.Exec("DELETE FROM a WHERE id = ?", q.AccountID+q.OwnerID) // @both
}

func Computed(w http.ResponseWriter, r *http.Request) {
	var q req
	json.NewDecoder(r.Body).Decode(&q)
	db.Exec("DELETE FROM a WHERE id = ?", pick(&q)) // @computed
}

func pick(q *req) string { return q.AccountID }

func main() {
	http.HandleFunc("/t", Tagged)
	http.HandleFunc("/p", Plain)
	http.HandleFunc("/b", Both)
	http.HandleFunc("/c", Computed)
	_ = http.ListenAndServe(":8080", nil)
}
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.test/bf\n\ngo 1.26\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	names := map[int][]string{}
	for _, fl := range runDir(t, dir).res.Flows {
		if fl.Class != "object_id" {
			continue
		}
		n := "<nil>"
		if fl.Source.Name != nil {
			n = *fl.Source.Name
		}
		names[fl.Sink.Line] = append(names[fl.Sink.Line], n)
	}
	lines := map[string]int{}
	for i, l := range strings.Split(src, "\n") {
		if k := strings.Index(l, "// @"); k >= 0 {
			lines[l[k+4:]] = i + 1
		}
	}
	want := map[string]string{"tagged": "account_id", "plain": "OwnerID", "both": "OwnerID,account_id", "computed": "<nil>", "tagother": "RefID", "noid": "<nil>"}
	for m, w := range want {
		got := append([]string(nil), names[lines[m]]...)
		sort.Strings(got)
		if strings.Join(got, ",") != w {
			t.Errorf("%s: source names %v, want %s", m, got, w)
		}
	}
}
