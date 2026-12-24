package object

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

// The entries of an object_id flow with identity none: the functions that can start it.

func TestFlowEntries(t *testing.T) {
	many := ""
	for i := 0; i < 70; i++ {
		many += fmt.Sprintf("func caller%d(c *gin.Context) { target(c) }\n", i)
	}
	cases := map[string]struct {
		extra string
		body  string
		want  string // "<id flows' identities> fn:called,..." per flow, sorted; "-" for no entries
	}{
		"direct": {body: "\tvar cf Conf\n\tdb.First(&cf, c.Param(\"id\"))\n\tc.JSON(200, cf)", want: "none H:false"},
		"called_from_a_public_function": {extra: `func GetDoc(c *gin.Context) {
	var cf Conf
	db.First(&cf, c.Param("id"))
	c.JSON(200, cf)
}
func PublicDoc(c *gin.Context) { GetDoc(c) }
`, body: "\tc.Status(200)", want: "none GetDoc:true,PublicDoc:false"},
		"closure_helper": {extra: `func withID(c *gin.Context, name string, f func(string)) { f(c.Param(name)) }
func DeleteUser(c *gin.Context) {
	withID(c, "id", func(id string) { db.Delete(&Conf{}, id) })
}
`, body: "\tc.Status(200)", want: "none DeleteUser:false"},
		"closure_helper_shared_sink": {extra: `func withID(c *gin.Context, name string, f func(string)) { f(c.Param(name)) }
func removeUser(id string) { db.Delete(&Conf{}, id) }
func DeleteUser(c *gin.Context) { withID(c, "id", func(id string) { removeUser(id) }) }
func PublicDelete(c *gin.Context) { withID(c, "id", func(id string) { removeUser(id) }) }
`, body: "\tc.Status(200)", want: "none DeleteUser:false,PublicDelete:false"},
		"cycle": {extra: `func ping(c *gin.Context, n int) {
	if n > 2 {
		var cf Conf
		db.First(&cf, c.Param("id"))
		return
	}
	pong(c, n+1)
}
func pong(c *gin.Context, n int) { ping(c, n+1) }
`, body: "\tping(c, 0)", want: "none H:false,ping:true,pong:true"},
		"too_many_callers": {extra: "func target(c *gin.Context) {\n\tvar cf Conf\n\tdb.First(&cf, c.Param(\"id\"))\n}\n" + many,
			body: "\ttarget(c)", want: "none -"},
		"method_handler": {extra: `type API struct{}
func (a *API) GetDoc(c *gin.Context) {
	var cf Conf
	db.First(&cf, c.Param("id"))
}
func Reg(r *gin.Engine, a *API) { r.GET("/docs/:id", a.GetDoc) }
`, body: "\tc.Status(200)", want: "none GetDoc:false"},
		"method_handler_called_by_a_public_one": {extra: `type API struct{}
func (a *API) GetDoc(c *gin.Context) {
	var cf Conf
	db.First(&cf, c.Param("id"))
}
func (a *API) PublicDoc(c *gin.Context) { a.GetDoc(c) }
func Reg(r *gin.Engine, a *API) { r.GET("/admin/:id", a.GetDoc); r.GET("/docs/:id", a.PublicDoc) }
`, body: "\tc.Status(200)", want: "none GetDoc:false,PublicDoc:false"},
		"method_with_closure_helper": {extra: `type API struct{}
func withID(c *gin.Context, name string, f func(string)) { f(c.Param(name)) }
func (a *API) DeleteDoc(c *gin.Context) { withID(c, "id", func(id string) { db.Delete(&Conf{}, id) }) }
func Reg(r *gin.Engine, a *API) { r.DELETE("/docs/:id", a.DeleteDoc) }
`, body: "\tc.Status(200)", want: "none DeleteDoc:false"},
		"interface_caller": {extra: `type Getter interface{ GetDoc(c *gin.Context) }
type API struct{}
func (a *API) GetDoc(c *gin.Context) {
	var cf Conf
	db.First(&cf, c.Param("id"))
}
func PublicDoc(c *gin.Context) { var g Getter = &API{}; g.GetDoc(c) }
func Reg(r *gin.Engine, a *API) { r.GET("/admin/:id", a.GetDoc) }
`, body: "\tc.Status(200)", want: "none GetDoc:false,PublicDoc:false"},
		"literal_run_outside_the_module": {extra: `func TxDoc(c *gin.Context) {
	db.Transaction(func(tx *gorm.DB) error {
		var cf Conf
		return tx.First(&cf, c.Param("id")).Error
	})
}
func PublicDoc(c *gin.Context) { TxDoc(c) }
`, body: "\tc.Status(200)", want: "none PublicDoc:false,TxDoc:true"},
		"not_none": {body: "\tvar cf Conf\n\tdb.First(&cf, c.Param(\"id\"))\n\tif !isOwner(c, &cf) {\n\t\treturn\n\t}", want: "unknown -"},
	}
	names := make([]string, 0, len(cases))
	for n := range cases {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		c := cases[name]
		dir := t.TempDir()
		src := weakHead + c.extra + "\nfunc H(c *gin.Context) {\n" + c.body + "\n}\n"
		writeTree(t, dir, map[string]string{
			"go.mod":  "module example.test/weak\n\ngo 1.26\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n\tgorm.io/gorm v1.25.12\n)\n",
			"main.go": src,
		})
		var got []string
		for _, fl := range runDir(t, dir).res.Flows {
			if fl.Class != "object_id" || fl.Identity == nil {
				continue
			}
			var es []string
			for _, e := range fl.Entries {
				es = append(es, fmt.Sprintf("%s:%v", short(&e.Function), e.Called))
			}
			s := "-"
			if len(es) > 0 {
				s = strings.Join(es, ",")
			}
			got = append(got, *fl.Identity+" "+s)
		}
		sort.Strings(got)
		if g := strings.Join(got, "; "); g != c.want {
			t.Errorf("%s: entries = %s, want %s", name, g, c.want)
		}
	}
}

// A function whose body was cut for type errors has no calls in the program: when its source names a function
// of the walk, the entries are not known.
func TestFlowEntriesWithACutCaller(t *testing.T) {
	const head = `type API struct{}
func (a *API) GetDoc(c *gin.Context) { a.load(c) }
func (a *API) load(c *gin.Context) {
	var cf Conf
	db.First(&cf, c.Param("id"))
}
func Reg(r *gin.Engine, a *API) { r.GET("/docs/:id", a.GetDoc) }
`
	cases := map[string]struct{ extra, want string }{
		"no_cut_function":     {"", "none GetDoc:false,load:true"},
		"cut_public_caller":   {"func (a *API) PublicDoc(c *gin.Context) { metrics.Inc(\"x\"); a.load(c) }\n", "none -"},
		"cut_handler_caller":  {"func PublicDoc(c *gin.Context) { metrics.Inc(\"x\"); (&API{}).GetDoc(c) }\n", "none -"},
		"cut_package_literal": {"var PublicDoc gin.HandlerFunc = func(c *gin.Context) { metrics.Inc(\"x\"); (&API{}).load(c) }\n", "none -"},
		"cut_caller_below_the_source": {`func (a *API) UserDelete(c *gin.Context) { metrics.Inc("x"); a.remove(c.Param("id")) }
`, "none -"},
		"cut_and_unrelated": {"func Other(c *gin.Context) { metrics.Inc(\"x\"); c.Status(200) }\n", "none GetDoc:false,load:true"},
	}
	for name, c := range cases {
		dir := t.TempDir()
		head := head
		if name == "cut_caller_below_the_source" {
			head = `type API struct{}
func (a *API) AdminDelete(c *gin.Context) { a.remove(c.Param("id")) }
func (a *API) remove(id string) { db.Delete(&Conf{}, id) }
func Reg(r *gin.Engine, a *API) { r.DELETE("/docs/:id", a.AdminDelete) }
`
		}
		src := strings.Replace(weakHead, "import (", "import (\n\t\"example.org/none/metrics\"", 1) + head + c.extra
		if !strings.Contains(c.extra, "metrics") {
			src = weakHead + head
		}
		writeTree(t, dir, map[string]string{
			"go.mod":  "module example.test/weak\n\ngo 1.26\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n\tgorm.io/gorm v1.25.12\n)\n",
			"main.go": src,
		})
		got := ""
		for _, fl := range runDir(t, dir).res.Flows {
			if fl.Class != "object_id" || fl.Identity == nil {
				continue
			}
			var es []string
			for _, e := range fl.Entries {
				es = append(es, fmt.Sprintf("%s:%v", short(&e.Function), e.Called))
			}
			got = *fl.Identity + " " + strings.Join(es, ",")
			if len(es) == 0 {
				got += "-"
			}
		}
		if got != c.want {
			t.Errorf("%s: entries = %s, want %s", name, got, c.want)
		}
	}
}
