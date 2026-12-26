package service

import (
	"database/sql"

	"example.test/taint_layers/repository"
)

// Lookup forwards to the repository.
func Lookup(db *sql.DB, name string) error {
	return repository.FindByName(db, name)
}
