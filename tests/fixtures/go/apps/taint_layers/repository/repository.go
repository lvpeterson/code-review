package repository

import "database/sql"

// FindByName builds its query by concatenation.
func FindByName(db *sql.DB, name string) error {
	rows, err := db.Query("SELECT id FROM users WHERE name = '" + name + "'")
	if err != nil {
		return err
	}
	return rows.Close()
}
