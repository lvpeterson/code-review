package repo

import (
	"database/sql"

	"example.test/taint_boundary/models"
	"gorm.io/gorm"
)

var DB *sql.DB
var G *gorm.DB

func SQLDirect(q string) { DB.Query("SELECT * FROM t WHERE n = '" + q + "'") }

func OrderByID(id string) *sql.Row { return DB.QueryRow("SELECT * FROM orders WHERE id = $1", id) }

func Load(id string, u *models.User) { G.First(u, "id = ?", id) }

func Create(u *models.User) { G.Create(u) }
