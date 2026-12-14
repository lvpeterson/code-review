package object

import (
	"sort"
	"strings"
	"testing"
)

// Weak evidence of an ownership or administrator check turns a plain finding (none) into unknown, and nothing
// else: the cases below pin both the shapes that must become unknown and those that must stay none.

const weakHead = `package main

import (
	"context"
	"errors"
	"log"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type Conf struct {
	ID       string
	UserID   string
	Name     string
	PageSize int
}

type Session struct {
	UserID  string
	IsAdmin bool
}

var db *gorm.DB
var adminOnly bool

var _ = errors.New
var _ = context.Background
var _ = log.Println

func isOwner(c *gin.Context, cf *Conf) bool { return cf.UserID == c.GetString("uid") }

func (cf *Conf) OwnedBy(c *gin.Context) bool { return cf.UserID == c.GetString("uid") }

func userByID(id string) (*Conf, error) {
	var u Conf
	err := db.First(&u, id).Error
	return &u, err
}

func userByBoth(uid, id string) (*Conf, error) {
	var u Conf
	err := db.Where("user_id = ?", uid).First(&u, id).Error
	return &u, err
}

func isAdmin(c *gin.Context) bool { return c.GetBool("is_admin") }

func isLoggedIn(c *gin.Context) bool { return c.GetString("uid") != "" }

func isAdminMode() bool { return adminOnly }

func main() {}

`

type weakCase struct {
	extra string // functions and types the handler uses
	body  string // the body of func H(c *gin.Context)
	want  string // the identities of the object_id flows, sorted, joined by a comma
}

func weakCases() map[string]weakCase {
	loadCf := "\tid := c.Param(\"id\")\n\tvar cf Conf\n\tdb.First(&cf, id)\n"
	return map[string]weakCase{
		// ---- W1: an ownership helper ----
		"w1_func": {body: loadCf + `	if !isOwner(c, &cf) {
		c.AbortWithStatus(403)
		return
	}
	c.JSON(200, cf)`, want: "unknown"},
		"w1_method": {body: loadCf + `	if !cf.OwnedBy(c) {
		c.AbortWithStatus(403)
		return
	}
	c.JSON(200, cf)`, want: "unknown"},
		"w1_error_result": {extra: `func canEdit(c *gin.Context, cf *Conf) error {
	if cf.UserID != c.GetString("uid") {
		return errors.New("no")
	}
	return nil
}
`, body: loadCf + `	if err := canEdit(c, &cf); err != nil {
		c.AbortWithStatus(403)
		return
	}
	c.JSON(200, cf)`, want: "unknown"},
		"w1_tuple_result": {extra: `func canEditT(c *gin.Context, cf *Conf) (bool, error) { return cf.UserID == c.GetString("uid"), nil }
`, body: loadCf + `	ok, _ := canEditT(c, &cf)
	if !ok {
		return
	}
	c.JSON(200, cf)`, want: "unknown"},
		"w1_nested": {extra: `func sameUser(a string, c *gin.Context) bool { return a == c.GetString("uid") }
func ownerLayer(c *gin.Context, cf *Conf) bool { return sameUser(cf.UserID, c) }
func ownerTop(c *gin.Context, cf *Conf) bool { return ownerLayer(c, cf) }
`, body: loadCf + `	if !ownerTop(c, &cf) {
		return
	}
	c.JSON(200, cf)`, want: "unknown"},
		"w1_too_deep": {extra: `func d0(a string, c *gin.Context) bool { return a == c.GetString("uid") }
func d1(c *gin.Context, cf *Conf) bool { return d0(cf.UserID, c) }
func d2(c *gin.Context, cf *Conf) bool { return d1(c, cf) }
func d3(c *gin.Context, cf *Conf) bool { return d2(c, cf) }
func d4(c *gin.Context, cf *Conf) bool { return d3(c, cf) }
`, body: loadCf + `	if !d4(c, &cf) {
		return
	}
	c.JSON(200, cf)`, want: "none"},
		"w1_cycle": {extra: `func ping(c *gin.Context, cf *Conf, n int) bool {
	if n > 3 {
		return false
	}
	return pong(c, cf, n+1)
}
func pong(c *gin.Context, cf *Conf, n int) bool { return ping(c, cf, n+1) || cf.UserID == c.GetString("uid") }
`, body: loadCf + `	if !ping(c, &cf, 0) {
		return
	}
	c.JSON(200, cf)`, want: "unknown"},
		"w1_and": {extra: `func ownerLive(c *gin.Context, cf *Conf) bool { return cf.ID != "" && cf.UserID == c.GetString("uid") }
`, body: loadCf + `	if !ownerLive(c, &cf) {
		return
	}
	c.JSON(200, cf)`, want: "unknown"},
		"w1_id_operand": {extra: `func sameID(c *gin.Context, id string) bool { return id == c.GetString("uid") }
`, body: `	id := c.Param("id")
	if !sameID(c, id) {
		return
	}
	var cf Conf
	db.First(&cf, id)
	c.JSON(200, cf)`, want: "unknown"},
		"w1_field_operand": {extra: `func ownsUser(c *gin.Context, uid string) bool { return uid == c.GetString("uid") }
`, body: loadCf + `	if !ownsUser(c, cf.UserID) {
		return
	}
	c.JSON(200, cf)`, want: "unknown"},
		"w1_nil_or": {body: loadCf + `	if cf.ID == "" || !isOwner(c, &cf) {
		return
	}
	c.JSON(200, cf)`, want: "unknown"},
		// must stay none
		"w1_unrelated": {extra: `func isValid(cf *Conf) bool { return cf.Name != "" }
`, body: loadCf + `	if !isValid(&cf) {
		return
	}
	c.JSON(200, cf)`, want: "none"},
		"w1_unrelated_ctx": {extra: `func isPublished(c *gin.Context, cf *Conf) bool {
	_ = c.GetString("uid")
	return cf.Name == "pub"
}
`, body: loadCf + `	if !isPublished(c, &cf) {
		return
	}
	c.JSON(200, cf)`, want: "none"},
		"w1_ignored": {body: loadCf + `	isOwner(c, &cf)
	c.JSON(200, cf)`, want: "none"},
		"w1_other_object": {body: loadCf + `	var other Conf
	if !isOwner(c, &other) {
		return
	}
	c.JSON(200, cf)`, want: "none"},
		"w1_two_chains": {extra: `func fetch(c *gin.Context, id string) *Conf {
	var cf Conf
	db.First(&cf, id)
	return &cf
}
func chainA(c *gin.Context, id string) {
	cf := fetch(c, id)
	if !isOwner(c, cf) {
		return
	}
	c.JSON(200, cf)
}
func chainB(c *gin.Context, id string) {
	cf := fetch(c, id)
	c.JSON(200, cf)
}
`, body: `	id := c.Param("id")
	chainA(c, id)
	chainB(c, id)`, want: "none"},
		"w1_two_chains_both": {extra: `func fetch(c *gin.Context, id string) *Conf {
	var cf Conf
	db.First(&cf, id)
	return &cf
}
func chainA(c *gin.Context, id string) {
	cf := fetch(c, id)
	if !isOwner(c, cf) {
		return
	}
	c.JSON(200, cf)
}
func chainB(c *gin.Context, id string) {
	cf := fetch(c, id)
	if !cf.OwnedBy(c) {
		return
	}
	c.JSON(200, cf)
}
`, body: `	id := c.Param("id")
	chainA(c, id)
	chainB(c, id)`, want: "unknown"},
		"w1_login_only": {body: loadCf + `	if !isLoggedIn(c) {
		return
	}
	c.JSON(200, cf)`, want: "none"},

		// ---- W2: the caller's id read from a loaded row ----
		"w2_compare": {body: `	user, err := userByID(c.GetString("uid"))
	if err != nil {
		return
	}
` + loadCf + `	if cf.UserID != user.ID {
		c.AbortWithStatus(403)
		return
	}
	c.JSON(200, cf)`, want: "unknown"},
		"w2_query_operand": {body: `	user, _ := userByID(c.GetString("uid"))
	var cf Conf
	db.Where("user_id = ?", user.ID).First(&cf, c.Param("id"))
	c.JSON(200, cf)`, want: "unknown"},
		"w2_passed_down": {extra: `func exists(g *gorm.DB, uid, id string) bool {
	var cf Conf
	return g.Where("user_id = ?", uid).First(&cf, id).Error == nil
}
`, body: `	user, _ := userByID(c.GetString("uid"))
	if exists(db, user.ID, c.Param("id")) {
		c.Status(200)
	}`, want: "unknown"},
		"w2_filled_var": {body: `	var user Conf
	db.First(&user, c.GetString("uid"))
	var cf Conf
	db.Where("user_id = ?", user.ID).First(&cf, c.Param("id"))
	c.JSON(200, cf)`, want: "unknown"},
		// must stay none
		"w2_not_id_field": {body: `	user, _ := userByID(c.GetString("uid"))
	var cf Conf
	db.Limit(user.PageSize).First(&cf, c.Param("id"))
	c.JSON(200, cf)`, want: "none"},
		"w2_row_by_request_id": {body: `	id := c.Param("id")
	other, _ := userByID(id)
	var cf Conf
	db.Where("user_id = ?", other.ID).First(&cf, id)
	c.JSON(200, cf)`, want: "none,none"},
		// the flow inside userByBoth is unknown already (an identity in a gorm query); the handler's stays none
		"w2_row_by_both": {body: `	id := c.Param("id")
	other, _ := userByBoth(c.GetString("uid"), id)
	var cf Conf
	db.Where("user_id = ?", other.ID).First(&cf, id)
	c.JSON(200, cf)`, want: "none,unknown"},
		"w2_self_compare": {body: loadCf + `	var other Conf
	db.First(&other, id)
	if cf.UserID != other.ID {
		return
	}
	c.JSON(200, cf)`, want: "none,none"},

		// ---- review fix F1: a handle, a context or a request value is not the caller's row ----
		"w2_handle_receiver": {body: `	g := c.MustGet("db").(*gorm.DB)
	var post Conf
	g.First(&post, "id = ?", c.Param("post_id"))
	var cm Conf
	g.Where("post_id = ?", post.ID).First(&cm, "id = ?", c.Param("id"))
	g.Delete(&cm)`, want: "none,none"},
		"w2_handle_helpers": {extra: `func getPost(g *gorm.DB, id string) *Conf {
	var p Conf
	g.First(&p, id)
	return &p
}
func getComment(g *gorm.DB, postID, id string) *Conf {
	var cm Conf
	g.Where("post_id = ?", postID).First(&cm, id)
	return &cm
}
`, body: `	g := c.MustGet("db").(*gorm.DB)
	post := getPost(g, c.Param("post_id"))
	cm := getComment(g, post.ID, c.Param("id"))
	c.JSON(200, cm)`, want: "none,none"},
		"w2_handle_compare": {body: `	g := c.MustGet("db").(*gorm.DB)
	var post Conf
	g.First(&post, "id = ?", c.Param("post_id"))
	var cf Conf
	g.First(&cf, c.Param("id"))
	if cf.UserID != post.ID {
		return
	}
	c.JSON(200, cf)`, want: "none,none"},
		"w2_ctx_operand": {extra: `func loadCtx(ctx context.Context, id string) *Conf {
	var p Conf
	_ = ctx
	db.First(&p, id)
	return &p
}
`, body: `	ctx := context.WithValue(context.Background(), "uid", c.GetString("uid"))
	post := loadCtx(ctx, c.Param("post_id"))
	var cm Conf
	db.Where("post_id = ?", post.ID).First(&cm, c.Param("id"))
	c.JSON(200, cm)`, want: "none,none"},
		"w2_row_by_other_request_value": {body: `	other, _ := userByBoth(c.GetString("uid"), c.Query("owner_id"))
	var cf Conf
	db.Where("user_id = ?", other.ID).First(&cf, c.Param("id"))
	c.JSON(200, cf)`, want: "none,unknown"},
		// the caller's id passed in a variadic list still counts
		"w2_variadic_load": {extra: `func rowBy(g *gorm.DB, args ...interface{}) *Conf {
	var u Conf
	g.Where("id = ?", args...).First(&u)
	return &u
}
`, body: `	user := rowBy(db, c.GetString("uid"))
	var cf Conf
	db.Where("user_id = ?", user.ID).First(&cf, c.Param("id"))
	c.JSON(200, cf)`, want: "unknown"},

		// ---- W3: an administrator check in code ----
		"w3_func": {body: `	if !isAdmin(c) {
		c.AbortWithStatus(403)
		return
	}
` + loadCf + `	c.JSON(200, cf)`, want: "unknown"},
		"w3_key": {body: `	if !c.GetBool("isAdmin") {
		c.AbortWithStatus(403)
		return
	}
` + loadCf + `	c.JSON(200, cf)`, want: "unknown"},
		"w3_field": {body: `	s := c.MustGet("session").(*Session)
	if !s.IsAdmin {
		c.AbortWithStatus(403)
		return
	}
` + loadCf + `	c.JSON(200, cf)`, want: "unknown"},
		"w3_own_compare_read": {body: loadCf + `	if !isAdmin(c) {
		if cf.UserID != c.GetString("uid") {
			c.AbortWithStatus(403)
			return
		}
	}
	c.JSON(200, cf)`, want: "unknown"},
		"w3_own_compare_update": {body: loadCf + `	if !isAdmin(c) {
		if cf.UserID != c.GetString("uid") {
			c.AbortWithStatus(403)
			return
		}
	}
	db.Save(&cf)`, want: "unknown"},
		"w3_own_compare_delete": {body: loadCf + `	if !isAdmin(c) {
		if cf.UserID != c.GetString("uid") {
			c.AbortWithStatus(403)
			return
		}
	}
	db.Delete(&cf)`, want: "unknown"},
		"w3_own_compare_model_update": {body: loadCf + `	if !isAdmin(c) {
		if cf.UserID != c.GetString("uid") {
			c.AbortWithStatus(403)
			return
		}
	}
	db.Model(&cf).Update("name", c.Query("name"))`, want: "unknown"},
		// must stay none
		"w3_login_only": {body: `	if !isLoggedIn(c) {
		return
	}
` + loadCf + `	c.JSON(200, cf)`, want: "none"},
		// review fix F2: the administrator branch comes after the load or the change
		"w3_view_split": {body: loadCf + `	if isAdmin(c) {
		c.JSON(200, gin.H{"conf": cf, "all": true})
		return
	}
	c.JSON(200, cf)`, want: "none"},
		"w3_delete_before": {body: `	id := c.Param("id")
	db.Delete(&Conf{}, id)
	if isAdmin(c) {
		c.JSON(200, "ok")
		return
	}
	c.Status(204)`, want: "none"},
		"w3_failing_side_continues": {body: `	if isAdmin(c) {
		log.Println("admin")
	}
` + loadCf + `	c.JSON(200, cf)`, want: "none"},
		"w3_no_identity": {body: `	if !isAdminMode() {
		return
	}
` + loadCf + `	c.JSON(200, cf)`, want: "none"},
	}
}

func TestWeakEvidence(t *testing.T) {
	cases := weakCases()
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
			if fl.Class == "object_id" && fl.Identity != nil {
				got = append(got, *fl.Identity)
			}
		}
		sort.Strings(got)
		g := strings.Join(got, ",")
		if g == "" {
			g = "<no flow>"
		}
		if g != c.want {
			t.Errorf("%s: identity = %s, want %s", name, g, c.want)
		}
	}
}
