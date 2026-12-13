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
