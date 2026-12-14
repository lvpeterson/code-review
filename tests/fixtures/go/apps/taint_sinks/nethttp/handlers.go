// Package nethttp has one vulnerable and one safe handler per taint class. The names say which: Vuln* must be
// reported, Safe* must not.
package nethttp

import (
	"context"
	"database/sql"
	"fmt"
	"html"
	"html/template"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	ttemplate "text/template"

	"github.com/go-ldap/ldap/v3"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"gopkg.in/yaml.v2"
)

var (
	db   *sql.DB
	coll *mongo.Collection
	conn *ldap.Conn
	tpl  = ttemplate.Must(ttemplate.New("t").Parse("{{.}}"))
)

type config struct {
	Name string
	Port int
}

func VulnSQL(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("name")
	db.Query("SELECT id FROM users WHERE name = '" + q + "'")
}

func SafeSQL(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("name")
	db.Query("SELECT id FROM users WHERE name = ?", q)
}

func VulnCommand(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("host")
	exec.Command("sh", "-c", "ping "+q)
}

func SafeCommand(w http.ResponseWriter, r *http.Request) {
	_ = r.FormValue("host")
	exec.Command("ping", "-c", "1", "localhost")
}

func VulnNoSQL(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("name")
	coll.Find(context.Background(), bson.M{"$where": q})
}

func SafeNoSQL(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("name")
	coll.Find(context.Background(), bson.M{"name": q})
}

func VulnLDAP(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("uid")
	req := ldap.NewSearchRequest("dc=example,dc=test", 2, 0, 0, 0, false, "(uid="+q+")", nil, nil)
	conn.Search(req)
}

func SafeLDAP(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("uid")
	req := ldap.NewSearchRequest("dc=example,dc=test", 2, 0, 0, 0, false, "(uid="+ldap.EscapeFilter(q)+")", nil, nil)
	conn.Search(req)
}

func VulnTemplate(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("t")
	template.New("x").Parse(q)
}

func SafeTemplate(w http.ResponseWriter, r *http.Request) {
	_ = r.FormValue("t")
	template.New("x").Parse("<b>{{.}}</b>")
}

func VulnXSSHTML(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("bio")
	_ = template.HTML(q)
}

func SafeXSSHTML(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("bio")
	_ = template.HTML(html.EscapeString(q))
}

func VulnXSSContext(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("cb")
	_ = template.JS(q)
}

func SafeXSSContext(w http.ResponseWriter, r *http.Request) {
	_ = r.FormValue("cb")
	_ = template.JS("1")
}

func VulnTextTemplate(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("v")
	tpl.Execute(w, q)
}

func SafeTextTemplate(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("v")
	tpl.Execute(os.Stdout, q)
}

func VulnWrite(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("v")
	fmt.Fprint(w, q)
}

func SafeWrite(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("v")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprint(w, q)
}

func VulnPath(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("file")
	os.Open(q)
}

func SafePath(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("file")
	os.Open(filepath.Join("/srv/files", filepath.Base(q)))
}

func VulnRedirect(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("next")
	http.Redirect(w, r, q, http.StatusFound)
}

func VulnRedirectHeader(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("next")
	w.Header().Set("Location", q)
}

func SafeRedirect(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("next")
	w.Header().Set("X-Next", q)
	http.Redirect(w, r, "/home", http.StatusFound)
}

func VulnSSRF(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("url")
	http.Get(q)
}

func SafeSSRF(w http.ResponseWriter, r *http.Request) {
	_ = r.FormValue("url")
	http.Get("https://example.test/health")
}

func VulnLog(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("user")
	log.Printf("login by %s", q)
}

func SafeLog(w http.ResponseWriter, r *http.Request) {
	q, _ := strconv.Atoi(r.FormValue("user"))
	log.Printf("login by %d", q)
}

func VulnDeser(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("doc")
	var m map[string]interface{}
	yaml.Unmarshal([]byte(q), &m)
}

func SafeDeser(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("doc")
	var c config
	yaml.Unmarshal([]byte(q), &c)
}

// VulnOutbound sends a response body from another service into SQL.
func VulnOutbound(w http.ResponseWriter, r *http.Request) {
	resp, err := http.Get("https://example.test/names")
	if err != nil {
		return
	}
	b, _ := io.ReadAll(resp.Body)
	db.Exec("DELETE FROM users WHERE name = '" + string(b) + "'")
}

func SafeOutbound(w http.ResponseWriter, r *http.Request) {
	resp, err := http.Get("https://example.test/names")
	if err != nil {
		return
	}
	b, _ := io.ReadAll(resp.Body)
	db.Exec("DELETE FROM users WHERE name = ?", string(b))
}
