package repository

import "gorm.io/gorm"

type User struct {
	ID   uint
	Name string
}

type Repository struct {
	DB *gorm.DB
}

// FindByName builds its condition by string concatenation.
func (r *Repository) FindByName(name string) ([]User, error) {
	var users []User
	res := r.DB.Where("name = '" + name + "'").Find(&users) // sink
	return users, res.Error
}
