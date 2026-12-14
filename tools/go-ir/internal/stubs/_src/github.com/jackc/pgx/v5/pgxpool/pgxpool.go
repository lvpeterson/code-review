// Declaration-only stand-in for github.com/jackc/pgx/v5/pgxpool, written from
// its public API. Bodies panic. Used only when the real package is absent.
package pgxpool

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type Config struct {
	ConnConfig *pgx.ConnConfig
	MaxConns   int32
	MinConns   int32
}

func ParseConfig(connString string) (*Config, error) { panic("stub") }

type Pool struct{}

func New(ctx context.Context, connString string) (*Pool, error)        { panic("stub") }
func NewWithConfig(ctx context.Context, config *Config) (*Pool, error) { panic("stub") }

func (p *Pool) Close()                                                               { panic("stub") }
func (p *Pool) Ping(ctx context.Context) error                                       { panic("stub") }
func (p *Pool) Acquire(ctx context.Context) (c *Conn, err error)                     { panic("stub") }
func (p *Pool) Begin(ctx context.Context) (pgx.Tx, error)                            { panic("stub") }
func (p *Pool) BeginTx(ctx context.Context, txOptions pgx.TxOptions) (pgx.Tx, error) { panic("stub") }
func (p *Pool) Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
	panic("stub")
}
func (p *Pool) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) { panic("stub") }
func (p *Pool) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row        { panic("stub") }
func (p *Pool) SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults         { panic("stub") }
func (p *Pool) CopyFrom(ctx context.Context, tableName pgx.Identifier, columnNames []string, rowSrc pgx.CopyFromSource) (int64, error) {
	panic("stub")
}

type Conn struct{}

func (c *Conn) Release()                                  { panic("stub") }
func (c *Conn) Conn() *pgx.Conn                           { panic("stub") }
func (c *Conn) Begin(ctx context.Context) (pgx.Tx, error) { panic("stub") }
func (c *Conn) Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
	panic("stub")
}
func (c *Conn) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) { panic("stub") }
func (c *Conn) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row        { panic("stub") }

// Tx is named by catalog rows; the real package returns pgx.Tx from Begin. This
// type has the same query methods.
type Tx struct{}

func (tx *Tx) Commit(ctx context.Context) error   { panic("stub") }
func (tx *Tx) Rollback(ctx context.Context) error { panic("stub") }
func (tx *Tx) Prepare(ctx context.Context, name, sql string) (*pgconn.StatementDescription, error) {
	panic("stub")
}
func (tx *Tx) Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
	panic("stub")
}
func (tx *Tx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) { panic("stub") }
func (tx *Tx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row        { panic("stub") }
