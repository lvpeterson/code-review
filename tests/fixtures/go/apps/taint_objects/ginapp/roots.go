package ginapp

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"example.test/taint_objects/models"
)

// rootDB is assigned once, in its declaration: every chain that starts on it starts from a plain handle.
var rootDB, _ = gorm.Open(nil)

// laterDB is assigned in a function: what it holds is not known.
var laterDB *gorm.DB

// SetLaterDB assigns laterDB.
func SetLaterDB(db *gorm.DB) { laterDB = db }

var seedDB, _ = gorm.Open(nil)

func init() { SetLaterDB(seedDB) }

type holder struct{ db *gorm.DB }

// RootGlobal starts the chain on a package variable that is never assigned again.
func RootGlobal(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	rootDB.Where("owner_id = ?", uid).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

// RootGlobalChain adds more plain calls to the chain.
func RootGlobalChain(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	rootDB.Model(&u).Where("tenant = ?", "t").Where("owner_id = ?", uid).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

func ownedByParam(c *gin.Context, tx *gorm.DB, id, uid string) {
	var u models.User
	tx.Where("owner_id = ?", uid).First(&u, id)
	c.JSON(http.StatusOK, u)
}

// RootParam passes the plain package variable: every caller of ownedByParam does.
func RootParam(c *gin.Context) {
	ownedByParam(c, rootDB, c.Param("id"), c.GetString("uid"))
}

// RootParamChain passes a plain chain on the package variable.
func RootParamChain(c *gin.Context) {
	ownedByParam(c, rootDB.Where("tenant = ?", "t"), c.Param("id"), c.GetString("uid"))
}

// RootLater starts on a variable assigned in a function.
func RootLater(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	laterDB.Where("owner_id = ?", uid).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

func ownedByOrParam(c *gin.Context, tx *gorm.DB, id, uid string) {
	var u models.User
	tx.Where("owner_id = ?", uid).First(&u, id)
	c.JSON(http.StatusOK, u)
}

// RootParamOr gives a parameter a widened chain (G5).
func RootParamOr(c *gin.Context) {
	ownedByOrParam(c, rootDB.Or("public = 1"), c.Param("id"), c.GetString("uid"))
}

// mixedDB is passed on by both callers of ownedByMixed.
var mixedDB, _ = gorm.Open(nil)

func ownedByMixed(c *gin.Context, tx *gorm.DB, id, uid string) {
	var u models.User
	tx.Where("owner_id = ?", uid).First(&u, id)
	c.JSON(http.StatusOK, u)
}

// RootMixedPlain and RootMixedOr call one helper: one call site is widened.
func RootMixedPlain(c *gin.Context) {
	ownedByMixed(c, mixedDB, c.Param("id"), c.GetString("uid"))
}

func RootMixedOr(c *gin.Context) {
	ownedByMixed(c, mixedDB.Not("owner_id = ?", "x"), c.Param("id"), c.GetString("uid"))
}

// escapeDB is passed to a helper that is also used as a value.
var escapeDB, _ = gorm.Open(nil)

func ownedByValue(c *gin.Context, tx *gorm.DB, id, uid string) {
	var u models.User
	tx.Where("owner_id = ?", uid).First(&u, id)
	c.JSON(http.StatusOK, u)
}

// RootParamEscapes passes the plain variable, but the helper is also taken as a value: callers are unknown.
func RootParamEscapes(c *gin.Context) {
	ownedByValue(c, escapeDB, c.Param("id"), c.GetString("uid"))
}

var ownedByValueRef = ownedByValue

// RootParamUnknownCaller has a parameter nobody in the module passes anything to.
func RootParamUnknownCaller(c *gin.Context, db *gorm.DB) {
	uid := c.GetString("uid")
	var u models.User
	db.Where("owner_id = ?", uid).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

// RootClosureParam gives a closure parameter a widened chain (G4).
func RootClosureParam(c *gin.Context) {
	uid := c.GetString("uid")
	id := c.Param("id")
	f := func(tx *gorm.DB) {
		var u models.User
		tx.Where("owner_id = ?", uid).First(&u, id)
		c.JSON(http.StatusOK, u)
	}
	f(rootDB.Or("public = 1"))
}

// RootRange binds the widened receiver in a range (G1).
func RootRange(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	for _, q := range []*gorm.DB{rootDB.Or("public = 1")} {
		q.Where("owner_id = ?", uid).First(&u, c.Param("id"))
	}
	c.JSON(http.StatusOK, u)
}

// RootTypeSwitch binds the widened receiver in a type switch (G2).
func RootTypeSwitch(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	var x any = rootDB.Or("public = 1")
	switch q := x.(type) {
	case *gorm.DB:
		q.Where("owner_id = ?", uid).First(&u, c.Param("id"))
	}
	c.JSON(http.StatusOK, u)
}

// RootAddr rebinds a parameter through its address (G3).
func RootAddr(c *gin.Context, db *gorm.DB) {
	uid := c.GetString("uid")
	var u models.User
	p := &db
	*p = db.Or("public = 1")
	db.Where("owner_id = ?", uid).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

// mergeDB is only used in RootPhi: a use in a Phi keeps a variable from being plain.
var mergeDB, _ = gorm.Open(nil)

// RootPhi widens one edge of a local (G6).
func RootPhi(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	q := mergeDB
	if c.Query("all") != "" {
		q = mergeDB.Or("public = 1")
	}
	q.Where("owner_id = ?", uid).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

// RootLocalField keeps the widened handle in a field of a local struct (G7).
func RootLocalField(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	h := &holder{db: rootDB.Or("public = 1")}
	h.db.Where("owner_id = ?", uid).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

// RootScopes hides an Or in a scope (G8).
func RootScopes(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	rootDB.Scopes(func(d *gorm.DB) *gorm.DB { return d.Or("public = 1") }).Where("owner_id = ?", uid).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

// RootLocalAlias starts on a local copy of the variable.
func RootLocalAlias(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	q := rootDB
	q.Where("owner_id = ?", uid).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

// RootSideOr widens a shared statement in place.
func RootSideOr(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	tx := rootDB.Where("owner_id = ?", uid)
	tx.Or("public = 1")
	tx.First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

var sideDB, _ = gorm.Open(nil)

func ownedBySide(c *gin.Context, tx *gorm.DB, id, uid string) {
	var u models.User
	tx.Where("owner_id = ?", uid).First(&u, id)
	c.JSON(http.StatusOK, u)
}

// RootParamSideOr widens the statement it passes in place, after building it.
func RootParamSideOr(c *gin.Context) {
	tx := sideDB.Where("tenant = ?", "t")
	tx.Or("public = 1")
	ownedBySide(c, tx, c.Param("id"), c.GetString("uid"))
}

func widened() *gorm.DB { return rootDB.Or("public = 1") }

// RootCallResult starts the chain on the result of a module function.
func RootCallResult(c *gin.Context) {
	uid := c.GetString("uid")
	var u models.User
	widened().Where("owner_id = ?", uid).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

// methodDB is passed to a method: not a function whose callers are all seen.
var methodDB, _ = gorm.Open(nil)

type ownerLoader struct{}

func (ownerLoader) load(c *gin.Context, tx *gorm.DB, id, uid string) {
	var u models.User
	tx.Where("owner_id = ?", uid).First(&u, id)
	c.JSON(http.StatusOK, u)
}

type loader interface {
	load(c *gin.Context, tx *gorm.DB, id, uid string)
}

// RootMethodIface calls a method statically with a plain handle and through an interface with a widened one:
// the interface call is not among the call sites seen.
func RootMethodIface(c *gin.Context) {
	ownerLoader{}.load(c, methodDB, c.Param("id"), c.GetString("uid"))
	var l loader = ownerLoader{}
	l.load(c, methodDB.Or("public = 1"), c.Param("id"), c.GetString("uid"))
}

// ptrDB is assigned once, in its declaration, but its pointee is replaced through the loaded pointer.
var ptrDB, _ = gorm.Open(nil)

func widenPtr() { *ptrDB = *ptrDB.Or("public = 1") }

// RootPointeeWrite starts on a variable whose pointee is overwritten with a widened chain.
func RootPointeeWrite(c *gin.Context) {
	widenPtr()
	uid := c.GetString("uid")
	var u models.User
	ptrDB.Where("owner_id = ?", uid).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

// wideDB is plain by its declaration, but widenParam overwrites its pointee.
var wideDB, _ = gorm.Open(nil)

func widenParam(db *gorm.DB) { *db = *db.Or("public = 1") }

func ownedByWritten(c *gin.Context, tx *gorm.DB, id, uid string) {
	var u models.User
	tx.Where("owner_id = ?", uid).First(&u, id)
	c.JSON(http.StatusOK, u)
}

// RootParamPointeeWrite passes the plain variable to a helper that overwrites its pointee.
func RootParamPointeeWrite(c *gin.Context) {
	widenParam(wideDB)
	ownedByWritten(c, wideDB, c.Param("id"), c.GetString("uid"))
}
