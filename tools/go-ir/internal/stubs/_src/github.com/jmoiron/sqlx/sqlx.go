// Declaration-only stand-in for github.com/jmoiron/sqlx, written from its
// public API. Bodies panic. Used only when the real package is absent.
package sqlx

import (
	"context"
	"database/sql"
)

// Interfaces. Catalog rows name a few extra methods (the Must forms, and
// Query/QueryRowx on Queryer, Preparex on Preparer); the concrete types below
// have all of them.
type Queryer interface {
	Query(query string, args ...interface{}) (*sql.Rows, error)
	Queryx(query string, args ...interface{}) (*Rows, error)
	QueryRowx(query string, args ...interface{}) *Row
}

type QueryerContext interface {
	QueryContext(ctx context.Context, query string, args ...interface{}) (*sql.Rows, error)
	QueryxContext(ctx context.Context, query string, args ...interface{}) (*Rows, error)
	QueryRowxContext(ctx context.Context, query string, args ...interface{}) *Row
}

type Execer interface {
	Exec(query string, args ...interface{}) (sql.Result, error)
	MustExec(query string, args ...interface{}) sql.Result
}

type ExecerContext interface {
	ExecContext(ctx context.Context, query string, args ...interface{}) (sql.Result, error)
	MustExecContext(ctx context.Context, query string, args ...interface{}) sql.Result
}

type Preparer interface {
	Prepare(query string) (*sql.Stmt, error)
	Preparex(query string) (*Stmt, error)
}

type PreparerContext interface {
	PrepareContext(ctx context.Context, query string) (*sql.Stmt, error)
	PreparexContext(ctx context.Context, query string) (*Stmt, error)
}

type Ext interface {
	Queryer
	Execer
}

type ExtContext interface {
	QueryerContext
	ExecerContext
}

type Row struct{}

func (r *Row) Scan(dest ...interface{}) error            { panic("stub") }
func (r *Row) StructScan(dest interface{}) error         { panic("stub") }
func (r *Row) MapScan(dest map[string]interface{}) error { panic("stub") }
func (r *Row) SliceScan() ([]interface{}, error)         { panic("stub") }
func (r *Row) Err() error                                { panic("stub") }

type Rows struct {
	*sql.Rows
}

func (r *Rows) StructScan(dest interface{}) error         { panic("stub") }
func (r *Rows) MapScan(dest map[string]interface{}) error { panic("stub") }
func (r *Rows) SliceScan() ([]interface{}, error)         { panic("stub") }

type Stmt struct {
	*sql.Stmt
}

func (s *Stmt) Get(dest interface{}, args ...interface{}) error    { panic("stub") }
func (s *Stmt) Select(dest interface{}, args ...interface{}) error { panic("stub") }
func (s *Stmt) QueryRowx(args ...interface{}) *Row                 { panic("stub") }
func (s *Stmt) Queryx(args ...interface{}) (*Rows, error)          { panic("stub") }
func (s *Stmt) MustExec(args ...interface{}) sql.Result            { panic("stub") }

type NamedStmt struct {
	Params      []string
	QueryString string
	Stmt        *Stmt
}

func (n *NamedStmt) Close() error                                { panic("stub") }
func (n *NamedStmt) Exec(arg ...interface{}) (sql.Result, error) { panic("stub") }
func (n *NamedStmt) ExecContext(ctx context.Context, arg ...interface{}) (sql.Result, error) {
	panic("stub")
}
func (n *NamedStmt) MustExec(arg ...interface{}) sql.Result { panic("stub") }
func (n *NamedStmt) MustExecContext(ctx context.Context, arg ...interface{}) sql.Result {
	panic("stub")
}
func (n *NamedStmt) Query(arg ...interface{}) (*sql.Rows, error) { panic("stub") }
func (n *NamedStmt) QueryContext(ctx context.Context, arg ...interface{}) (*sql.Rows, error) {
	panic("stub")
}
func (n *NamedStmt) QueryRow(arg ...interface{}) *Row                              { panic("stub") }
func (n *NamedStmt) QueryRowContext(ctx context.Context, arg ...interface{}) *Row  { panic("stub") }
func (n *NamedStmt) QueryRowx(arg ...interface{}) *Row                             { panic("stub") }
func (n *NamedStmt) QueryRowxContext(ctx context.Context, arg ...interface{}) *Row { panic("stub") }
func (n *NamedStmt) Queryx(arg ...interface{}) (*Rows, error)                      { panic("stub") }
func (n *NamedStmt) QueryxContext(ctx context.Context, arg ...interface{}) (*Rows, error) {
	panic("stub")
}
func (n *NamedStmt) Get(dest interface{}, arg ...interface{}) error    { panic("stub") }
func (n *NamedStmt) Select(dest interface{}, arg ...interface{}) error { panic("stub") }

type DB struct {
	*sql.DB
}

func Open(driverName, dataSourceName string) (*DB, error)    { panic("stub") }
func MustOpen(driverName, dataSourceName string) *DB         { panic("stub") }
func Connect(driverName, dataSourceName string) (*DB, error) { panic("stub") }
func MustConnect(driverName, dataSourceName string) *DB      { panic("stub") }
func NewDb(db *sql.DB, driverName string) *DB                { panic("stub") }

func (db *DB) DriverName() string                                                     { panic("stub") }
func (db *DB) Rebind(query string) string                                             { panic("stub") }
func (db *DB) BindNamed(query string, arg interface{}) (string, []interface{}, error) { panic("stub") }
func (db *DB) NamedQuery(query string, arg interface{}) (*Rows, error)                { panic("stub") }
func (db *DB) NamedQueryContext(ctx context.Context, query string, arg interface{}) (*Rows, error) {
	panic("stub")
}
func (db *DB) NamedExec(query string, arg interface{}) (sql.Result, error) { panic("stub") }
func (db *DB) NamedExecContext(ctx context.Context, query string, arg interface{}) (sql.Result, error) {
	panic("stub")
}
func (db *DB) Select(dest interface{}, query string, args ...interface{}) error { panic("stub") }
func (db *DB) SelectContext(ctx context.Context, dest interface{}, query string, args ...interface{}) error {
	panic("stub")
}
func (db *DB) Get(dest interface{}, query string, args ...interface{}) error { panic("stub") }
func (db *DB) GetContext(ctx context.Context, dest interface{}, query string, args ...interface{}) error {
	panic("stub")
}
func (db *DB) MustBegin() *Tx                                                 { panic("stub") }
func (db *DB) Beginx() (*Tx, error)                                           { panic("stub") }
func (db *DB) BeginTxx(ctx context.Context, opts *sql.TxOptions) (*Tx, error) { panic("stub") }
func (db *DB) Queryx(query string, args ...interface{}) (*Rows, error)        { panic("stub") }
func (db *DB) QueryxContext(ctx context.Context, query string, args ...interface{}) (*Rows, error) {
	panic("stub")
}
func (db *DB) QueryRowx(query string, args ...interface{}) *Row { panic("stub") }
func (db *DB) QueryRowxContext(ctx context.Context, query string, args ...interface{}) *Row {
	panic("stub")
}
func (db *DB) MustExec(query string, args ...interface{}) sql.Result { panic("stub") }
func (db *DB) MustExecContext(ctx context.Context, query string, args ...interface{}) sql.Result {
	panic("stub")
}
func (db *DB) Preparex(query string) (*Stmt, error)                             { panic("stub") }
func (db *DB) PreparexContext(ctx context.Context, query string) (*Stmt, error) { panic("stub") }
func (db *DB) PrepareNamed(query string) (*NamedStmt, error)                    { panic("stub") }
func (db *DB) PrepareNamedContext(ctx context.Context, query string) (*NamedStmt, error) {
	panic("stub")
}

type Tx struct {
	*sql.Tx
}

func (tx *Tx) DriverName() string                                                     { panic("stub") }
func (tx *Tx) Rebind(query string) string                                             { panic("stub") }
func (tx *Tx) BindNamed(query string, arg interface{}) (string, []interface{}, error) { panic("stub") }
func (tx *Tx) NamedQuery(query string, arg interface{}) (*Rows, error)                { panic("stub") }
func (tx *Tx) NamedQueryContext(ctx context.Context, query string, arg interface{}) (*Rows, error) {
	panic("stub")
}
func (tx *Tx) NamedExec(query string, arg interface{}) (sql.Result, error) { panic("stub") }
func (tx *Tx) NamedExecContext(ctx context.Context, query string, arg interface{}) (sql.Result, error) {
	panic("stub")
}
func (tx *Tx) Select(dest interface{}, query string, args ...interface{}) error { panic("stub") }
func (tx *Tx) SelectContext(ctx context.Context, dest interface{}, query string, args ...interface{}) error {
	panic("stub")
}
func (tx *Tx) Get(dest interface{}, query string, args ...interface{}) error { panic("stub") }
func (tx *Tx) GetContext(ctx context.Context, dest interface{}, query string, args ...interface{}) error {
	panic("stub")
}
func (tx *Tx) Queryx(query string, args ...interface{}) (*Rows, error) { panic("stub") }
func (tx *Tx) QueryxContext(ctx context.Context, query string, args ...interface{}) (*Rows, error) {
	panic("stub")
}
func (tx *Tx) QueryRowx(query string, args ...interface{}) *Row { panic("stub") }
func (tx *Tx) QueryRowxContext(ctx context.Context, query string, args ...interface{}) *Row {
	panic("stub")
}
func (tx *Tx) MustExec(query string, args ...interface{}) sql.Result { panic("stub") }
func (tx *Tx) MustExecContext(ctx context.Context, query string, args ...interface{}) sql.Result {
	panic("stub")
}
func (tx *Tx) Preparex(query string) (*Stmt, error)                             { panic("stub") }
func (tx *Tx) PreparexContext(ctx context.Context, query string) (*Stmt, error) { panic("stub") }
func (tx *Tx) PrepareNamed(query string) (*NamedStmt, error)                    { panic("stub") }
func (tx *Tx) PrepareNamedContext(ctx context.Context, query string) (*NamedStmt, error) {
	panic("stub")
}
func (tx *Tx) Stmtx(stmt interface{}) *Stmt { panic("stub") }

type Conn struct {
	*sql.Conn
}

func (c *Conn) Rebind(query string) string { panic("stub") }
func (c *Conn) SelectContext(ctx context.Context, dest interface{}, query string, args ...interface{}) error {
	panic("stub")
}
func (c *Conn) GetContext(ctx context.Context, dest interface{}, query string, args ...interface{}) error {
	panic("stub")
}
func (c *Conn) QueryxContext(ctx context.Context, query string, args ...interface{}) (*Rows, error) {
	panic("stub")
}
func (c *Conn) QueryRowxContext(ctx context.Context, query string, args ...interface{}) *Row {
	panic("stub")
}
func (c *Conn) PreparexContext(ctx context.Context, query string) (*Stmt, error) { panic("stub") }

// Package-level helpers.
func Get(q Queryer, dest interface{}, query string, args ...interface{}) error { panic("stub") }
func GetContext(ctx context.Context, q QueryerContext, dest interface{}, query string, args ...interface{}) error {
	panic("stub")
}
func Select(q Queryer, dest interface{}, query string, args ...interface{}) error { panic("stub") }
func SelectContext(ctx context.Context, q QueryerContext, dest interface{}, query string, args ...interface{}) error {
	panic("stub")
}
func MustExec(e Execer, query string, args ...interface{}) sql.Result { panic("stub") }
func MustExecContext(ctx context.Context, e ExecerContext, query string, args ...interface{}) sql.Result {
	panic("stub")
}
func NamedExec(e Ext, query string, arg interface{}) (sql.Result, error) { panic("stub") }
func NamedExecContext(ctx context.Context, e ExtContext, query string, arg interface{}) (sql.Result, error) {
	panic("stub")
}
func NamedQuery(e Ext, query string, arg interface{}) (*Rows, error) { panic("stub") }
func NamedQueryContext(ctx context.Context, e ExtContext, query string, arg interface{}) (*Rows, error) {
	panic("stub")
}
func Preparex(p Preparer, query string) (*Stmt, error) { panic("stub") }
func PreparexContext(ctx context.Context, p PreparerContext, query string) (*Stmt, error) {
	panic("stub")
}
func In(query string, args ...interface{}) (string, []interface{}, error) { panic("stub") }
func Named(query string, arg interface{}) (string, []interface{}, error)  { panic("stub") }
func Rebind(bindType int, query string) string                            { panic("stub") }
func BindNamed(bindType int, query string, arg interface{}) (string, []interface{}, error) {
	panic("stub")
}
