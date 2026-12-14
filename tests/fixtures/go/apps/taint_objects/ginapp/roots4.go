package ginapp

import (
	"net/http"
	"reflect"
	"unsafe"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"example.test/taint_objects/models"
)

// Every root below is plain by its declaration; each case but the controls reaches a write through a path
// the root check must refuse because the root has a use that is not a gorm chain receiver or a plain helper
// parameter.

var phiDB, _ = gorm.Open(nil)
var phiOther, _ = gorm.Open(nil)

// RootPhiWrite writes through a copy merged by a phi.
func RootPhiWrite(c *gin.Context) {
	p := phiDB
	if c.GetString("x") != "" {
		p = phiOther
	}
	*p = *p.Or("public = 1")
	var u models.User
	phiDB.Where("owner_id = ?", c.GetString("uid")).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

type dbHolder struct{ D *gorm.DB }

var fieldDB, _ = gorm.Open(nil)

// RootFieldWrite stores the pointer in a struct and writes through the field.
func RootFieldWrite(c *gin.Context) {
	h := new(dbHolder)
	h.D = fieldDB
	x := h.D.Or("public = 1")
	*h.D = *x
	var u models.User
	fieldDB.Where("owner_id = ?", c.GetString("uid")).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

var deepDB, _ = gorm.Open(nil)

func deepW1(d *gorm.DB) { deepW2(d) }
func deepW2(d *gorm.DB) { *d = *d.Or("public = 1") }

// RootDeepWrite writes two calls deep.
func RootDeepWrite(c *gin.Context) {
	deepW1(deepDB)
	var u models.User
	deepDB.Where("owner_id = ?", c.GetString("uid")).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

var unsafeDB, _ = gorm.Open(nil)

// RootUnsafeWrite writes through an unsafe.Pointer conversion.
func RootUnsafeWrite(c *gin.Context) {
	*(*gorm.DB)(unsafe.Pointer(unsafeDB)) = *unsafeDB.Or("public = 1")
	var u models.User
	unsafeDB.Where("owner_id = ?", c.GetString("uid")).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

var reflectDB, _ = gorm.Open(nil)

// RootReflectWrite writes through reflect.
func RootReflectWrite(c *gin.Context) {
	reflect.ValueOf(reflectDB).Elem().Set(reflect.ValueOf(reflectDB.Or("public = 1")).Elem())
	var u models.User
	reflectDB.Where("owner_id = ?", c.GetString("uid")).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

var goDB, _ = gorm.Open(nil)

// RootGoWrite writes in a goroutine closure.
func RootGoWrite(c *gin.Context) {
	go func() { *goDB = *goDB.Or("public = 1") }()
	var u models.User
	goDB.Where("owner_id = ?", c.GetString("uid")).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

var paramDeepDB, _ = gorm.Open(nil)

func helperDeepW(c *gin.Context, db *gorm.DB) {
	deepW1(db)
	var u models.User
	db.Where("owner_id = ?", c.GetString("uid")).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

// RootParamDeepWrite passes the plain variable to a helper that hands it to a writer two calls deep.
func RootParamDeepWrite(c *gin.Context) { helperDeepW(c, paramDeepDB) }

var paramPhiDB, _ = gorm.Open(nil)

func helperPhi(c *gin.Context, db *gorm.DB) {
	d := db
	if c.GetString("x") != "" {
		d = phiOther
	}
	*d = *d.Or("public = 1")
	var u models.User
	db.Where("owner_id = ?", c.GetString("uid")).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

// RootParamPhiWrite passes the plain variable to a helper that writes through a phi copy of the parameter.
func RootParamPhiWrite(c *gin.Context) { helperPhi(c, paramPhiDB) }

var closureDB, _ = gorm.Open(nil)

// RootClosureCapture captures the loaded handle in a closure that writes through it.
func RootClosureCapture(c *gin.Context) {
	h := closureDB
	f := func() { *h = *h.Or("public = 1") }
	f()
	var u models.User
	closureDB.Where("owner_id = ?", c.GetString("uid")).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

var deferDB, _ = gorm.Open(nil)

func deferWiden(d *gorm.DB) { *d = *d.Or("public = 1") }

// RootDeferWrite passes the handle to a deferred call.
func RootDeferWrite(c *gin.Context) {
	defer deferWiden(deferDB)
	var u models.User
	deferDB.Where("owner_id = ?", c.GetString("uid")).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

var ifaceDB, _ = gorm.Open(nil)

// RootIfaceUse converts the handle to an interface that something else may hold.
func RootIfaceUse(c *gin.Context) {
	var x any = ifaceDB
	_ = x
	var u models.User
	ifaceDB.Where("owner_id = ?", c.GetString("uid")).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

var plainDeepDB, _ = gorm.Open(nil)

func plainDeepA(c *gin.Context, tx *gorm.DB) { plainDeepB(c, tx) }

func plainDeepB(c *gin.Context, tx *gorm.DB) {
	var u models.User
	tx.Where("owner_id = ?", c.GetString("uid")).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

// RootPlainDeep is the control: the handle only passes through helper parameters to a gorm chain.
func RootPlainDeep(c *gin.Context) { plainDeepA(c, plainDeepDB) }
