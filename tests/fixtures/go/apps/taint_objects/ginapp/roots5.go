package ginapp

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"example.test/taint_objects/models"
)

// A gorm chain never proves an owner filter: whatever the root and the calls, the result is unknown.

var shapeDB, _ = gorm.Open(nil)

func sideOnLive(c *gin.Context, d *gorm.DB, id, uid string) {
	d.Or("public = 1")
	var u models.User
	d.Where("owner_id = ?", uid).First(&u, id)
	c.JSON(http.StatusOK, u)
}

// ShapeLiveSide widens a live statement in place through a discarded call.
func ShapeLiveSide(c *gin.Context) {
	sideOnLive(c, shapeDB.Where("tenant = ?", "t"), c.Param("id"), c.GetString("uid"))
}

// ShapeSessionNewDB starts an empty statement after the owner condition.
func ShapeSessionNewDB(c *gin.Context) {
	var u models.User
	shapeDB.Where("owner_id = ?", c.GetString("uid")).Session(&gorm.Session{NewDB: true}).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

// ShapeTableJoin names a second table in Table.
func ShapeTableJoin(c *gin.Context) {
	var u models.User
	shapeDB.Table("docs JOIN shares ON 1 = 1").Where("owner_id = ?", c.GetString("uid")).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

// ShapeSelectComment comments out the rest of the statement.
func ShapeSelectComment(c *gin.Context) {
	var u models.User
	shapeDB.Select("* FROM users --").Where("owner_id = ?", c.GetString("uid")).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

// ShapeWhereNewlineOr joins a second condition with OR on a new line.
func ShapeWhereNewlineOr(c *gin.Context) {
	var u models.User
	shapeDB.Where("tenant = 't'\nOR public = 1").Where("owner_id = ?", c.GetString("uid")).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}

func widenCallback(d *gorm.DB) { d.Or("public = 1") }

func init() {
	_ = shapeDB.Session(&gorm.Session{}).Callback().Query().Register("widen", widenCallback)
}

// ShapeCallback runs on a handle whose callbacks widen every query.
func ShapeCallback(c *gin.Context) {
	var u models.User
	shapeDB.Where("owner_id = ?", c.GetString("uid")).First(&u, c.Param("id"))
	c.JSON(http.StatusOK, u)
}
