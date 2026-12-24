// Declaration-only stand-in for gorm.io/gorm, written from its public API.
// Bodies panic. Used only when the real package is absent.
package gorm

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"gorm.io/gorm/clause"
)

var (
	ErrRecordNotFound     = errors.New("record not found")
	ErrInvalidTransaction = errors.New("invalid transaction")
	ErrInvalidData        = errors.New("unsupported data")
	ErrInvalidDB          = errors.New("invalid db")
	ErrDuplicatedKey      = errors.New("duplicated key not allowed")
)

type Model struct {
	ID        uint `gorm:"primarykey"`
	CreatedAt time.Time
	UpdatedAt time.Time
	DeletedAt DeletedAt `gorm:"index"`
}

type DeletedAt sql.NullTime

type Dialector interface {
	Name() string
	Initialize(*DB) error
}

type Option interface {
	Apply(*Config) error
	AfterInitialize(*DB) error
}

type Config struct {
	SkipDefaultTransaction bool
	DryRun                 bool
	PrepareStmt            bool
	DisableAutomaticPing   bool
	Dialector
}

type Session struct {
	DryRun      bool
	PrepareStmt bool
	NewDB       bool
	Context     context.Context
}

type Statement struct {
	*DB
	Table string
	SQL   string
	Vars  []interface{}
}

func Open(dialector Dialector, opts ...Option) (db *DB, err error) { panic("stub") }

func Expr(expr string, args ...interface{}) clause.Expr { panic("stub") }

type DB struct {
	*Config
	Error        error
	RowsAffected int64
	Statement    *Statement
}

func (db *DB) Session(config *Session) *DB                                     { panic("stub") }
func (db *DB) WithContext(ctx context.Context) *DB                             { panic("stub") }
func (db *DB) Debug() *DB                                                      { panic("stub") }
func (db *DB) Set(key string, value interface{}) *DB                           { panic("stub") }
func (db *DB) Get(key string) (interface{}, bool)                              { panic("stub") }
func (db *DB) DB() (*sql.DB, error)                                            { panic("stub") }
func (db *DB) Clauses(conds ...clause.Expression) *DB                          { panic("stub") }
func (db *DB) Model(value interface{}) *DB                                     { panic("stub") }
func (db *DB) Table(name string, args ...interface{}) *DB                      { panic("stub") }
func (db *DB) Distinct(args ...interface{}) *DB                                { panic("stub") }
func (db *DB) Select(query interface{}, args ...interface{}) *DB               { panic("stub") }
func (db *DB) Omit(columns ...string) *DB                                      { panic("stub") }
func (db *DB) Where(query interface{}, args ...interface{}) *DB                { panic("stub") }
func (db *DB) Not(query interface{}, args ...interface{}) *DB                  { panic("stub") }
func (db *DB) Or(query interface{}, args ...interface{}) *DB                   { panic("stub") }
func (db *DB) Joins(query string, args ...interface{}) *DB                     { panic("stub") }
func (db *DB) InnerJoins(query string, args ...interface{}) *DB                { panic("stub") }
func (db *DB) Group(name string) *DB                                           { panic("stub") }
func (db *DB) Having(query interface{}, args ...interface{}) *DB               { panic("stub") }
func (db *DB) Order(value interface{}) *DB                                     { panic("stub") }
func (db *DB) Limit(limit int) *DB                                             { panic("stub") }
func (db *DB) Offset(offset int) *DB                                           { panic("stub") }
func (db *DB) Scopes(funcs ...func(*DB) *DB) *DB                               { panic("stub") }
func (db *DB) Preload(query string, args ...interface{}) *DB                   { panic("stub") }
func (db *DB) Unscoped() *DB                                                   { panic("stub") }
func (db *DB) Create(value interface{}) *DB                                    { panic("stub") }
func (db *DB) CreateInBatches(value interface{}, batchSize int) *DB            { panic("stub") }
func (db *DB) Save(value interface{}) *DB                                      { panic("stub") }
func (db *DB) First(dest interface{}, conds ...interface{}) *DB                { panic("stub") }
func (db *DB) Take(dest interface{}, conds ...interface{}) *DB                 { panic("stub") }
func (db *DB) Last(dest interface{}, conds ...interface{}) *DB                 { panic("stub") }
func (db *DB) Find(dest interface{}, conds ...interface{}) *DB                 { panic("stub") }
func (db *DB) FirstOrInit(dest interface{}, conds ...interface{}) *DB          { panic("stub") }
func (db *DB) FirstOrCreate(dest interface{}, conds ...interface{}) *DB        { panic("stub") }
func (db *DB) Update(column string, value interface{}) *DB                     { panic("stub") }
func (db *DB) Updates(values interface{}) *DB                                  { panic("stub") }
func (db *DB) UpdateColumn(column string, value interface{}) *DB               { panic("stub") }
func (db *DB) UpdateColumns(values interface{}) *DB                            { panic("stub") }
func (db *DB) Delete(value interface{}, conds ...interface{}) *DB              { panic("stub") }
func (db *DB) Count(count *int64) *DB                                          { panic("stub") }
func (db *DB) Pluck(column string, dest interface{}) *DB                       { panic("stub") }
func (db *DB) Scan(dest interface{}) *DB                                       { panic("stub") }
func (db *DB) Row() *sql.Row                                                   { panic("stub") }
func (db *DB) Rows() (*sql.Rows, error)                                        { panic("stub") }
func (db *DB) Raw(sql string, values ...interface{}) *DB                       { panic("stub") }
func (db *DB) Exec(sql string, values ...interface{}) *DB                      { panic("stub") }
func (db *DB) Transaction(fc func(tx *DB) error, opts ...*sql.TxOptions) error { panic("stub") }
func (db *DB) Begin(opts ...*sql.TxOptions) *DB                                { panic("stub") }
func (db *DB) Commit() *DB                                                     { panic("stub") }
func (db *DB) Rollback() *DB                                                   { panic("stub") }
func (db *DB) Callback() *callbacks                                            { panic("stub") }
func (db *DB) AutoMigrate(dst ...interface{}) error                            { panic("stub") }

type callbacks struct{}
type processor struct{}

func (c *callbacks) Query() *processor                        { panic("stub") }
func (p *processor) Register(name string, fn func(*DB)) error { panic("stub") }
