package gorm

type DB struct{}

func (db *DB) First(dest any, conds ...any) *DB  { return db }
func (db *DB) Create(value any) *DB              { return db }
func (db *DB) Save(value any) *DB                { return db }
func (db *DB) Where(q any, args ...any) *DB      { return db }
