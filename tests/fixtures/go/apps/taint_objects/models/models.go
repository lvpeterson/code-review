// Package models holds the structs of the taint_objects fixture.
package models

import "gorm.io/gorm"

// User is a stored model: it embeds gorm.Model.
type User struct {
	gorm.Model
	Name    string `json:"name"`
	Email   string `json:"email"`
	OwnerID string `json:"owner_id"`
	Role    string `json:"role"`
	PasswordHash string `json:"password_hash"`
	Secret  string `json:"-"`
}

// UserInput is a DTO: nothing marks it as stored, and its Role is kept out of binding.
type UserInput struct {
	Name  string `json:"name"`
	Email string `json:"email"`
	Role  string `json:"role" binding:"-"`
}

// Address is a nested struct.
type Address struct {
	City string `json:"city"`
}

// Profile refers to two other structs, one of them through a pointer.
type Profile struct {
	Address Address `json:"address"`
	Owner   *User   `json:"owner"`
	Tags    []Tag   `json:"tags"`
}

// Tag is a struct reached through a slice.
type Tag struct {
	Label string `json:"label"`
}

// Account is stored (it carries db tags) and has no gorm.Model.
type Account struct {
	ID     string `db:"id" json:"id"`
	UserID string `db:"user_id" json:"user_id"`
}
