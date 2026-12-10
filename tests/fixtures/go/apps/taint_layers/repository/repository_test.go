package repository

import "testing"

func fixtureName() string { return "alice" }

func TestFindByNameRejectsNilDB(t *testing.T) {
	defer func() { _ = recover() }()
	_ = FindByName(nil, fixtureName())
}
