package models

type User struct {
	ID           uint
	Role         string
	PasswordHash string
}
