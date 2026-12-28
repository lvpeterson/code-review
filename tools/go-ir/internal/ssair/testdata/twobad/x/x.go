package x

import "gorm.io/gorm"

func Where(db *gorm.DB, s string) { db.Where(s) }
