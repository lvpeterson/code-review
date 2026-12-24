// Declaration-only stand-in for github.com/jackc/pgx/v5, written from its
// public API. Bodies panic. Used only when the real package is absent.
package pgx

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
)

var (
	ErrNoRows      = errors.New("no rows in result set")
	ErrTxClosed    = errors.New("tx is closed")
	ErrTooManyRows = errors.New("too many rows in result set")
)

type TxIsoLevel string

type TxOptions struct {
	IsoLevel TxIsoLevel
}

type NamedArgs map[string]any

type QueryRewriter interface {
	RewriteQuery(ctx context.Context, conn *Conn, sql string, args []any) (newSQL string, newArgs []any, err error)
}

type QueryExecMode int32

type ConnConfig struct {
	ConnString string
	Host       string
	Port       uint16
	Database   string
	User       string
	Password   string
}

func ParseConfig(connString string) (*ConnConfig, error) { panic("stub") }

type Row interface {
	Scan(dest ...any) error
}

type Rows interface {
	Close()
	Err() error
	CommandTag() pgconn.CommandTag
	Next() bool
	Scan(dest ...any) error
	Values() ([]any, error)
	RawValues() [][]byte
}

type CopyFromSource interface {
	Next() bool
	Values() ([]any, error)
	Err() error
}

func CopyFromRows(rows [][]any) CopyFromSource { panic("stub") }

type Identifier []string

func (ident Identifier) Sanitize() string { panic("stub") }

type BatchResults interface {
	Exec() (pgconn.CommandTag, error)
	Query() (Rows, error)
	QueryRow() Row
	Close() error
}

type Batch struct{}

type QueuedQuery struct {
	SQL       string
	Arguments []any
}

func (b *Batch) Queue(query string, arguments ...any) *QueuedQuery { panic("stub") }
func (b *Batch) Len() int                                          { panic("stub") }

type Tx interface {
	Begin(ctx context.Context) (Tx, error)
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
	CopyFrom(ctx context.Context, tableName Identifier, columnNames []string, rowSrc CopyFromSource) (int64, error)
	SendBatch(ctx context.Context, b *Batch) BatchResults
	Prepare(ctx context.Context, name, sql string) (*pgconn.StatementDescription, error)
	Exec(ctx context.Context, sql string, arguments ...any) (commandTag pgconn.CommandTag, err error)
	Query(ctx context.Context, sql string, args ...any) (Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) Row
	Conn() *Conn
}

type Conn struct{}

func Connect(ctx context.Context, connString string) (*Conn, error)            { panic("stub") }
func ConnectConfig(ctx context.Context, connConfig *ConnConfig) (*Conn, error) { panic("stub") }

func (c *Conn) Close(ctx context.Context) error                              { panic("stub") }
func (c *Conn) Ping(ctx context.Context) error                               { panic("stub") }
func (c *Conn) Begin(ctx context.Context) (Tx, error)                        { panic("stub") }
func (c *Conn) BeginTx(ctx context.Context, txOptions TxOptions) (Tx, error) { panic("stub") }
func (c *Conn) Prepare(ctx context.Context, name, sql string) (sd *pgconn.StatementDescription, err error) {
	panic("stub")
}
func (c *Conn) Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
	panic("stub")
}
func (c *Conn) Query(ctx context.Context, sql string, args ...any) (Rows, error) { panic("stub") }
func (c *Conn) QueryRow(ctx context.Context, sql string, args ...any) Row        { panic("stub") }
func (c *Conn) SendBatch(ctx context.Context, b *Batch) BatchResults             { panic("stub") }
func (c *Conn) CopyFrom(ctx context.Context, tableName Identifier, columnNames []string, rowSrc CopyFromSource) (int64, error) {
	panic("stub")
}

// Querier and QueryExecer are named by catalog rows; the real package has
// similar interfaces, with these methods.
type Querier interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) Row
}

type QueryExecer interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) Row
}

func CollectRows[T any](rows Rows, fn func(row CollectableRow) (T, error)) ([]T, error) {
	panic("stub")
}
func CollectOneRow[T any](rows Rows, fn func(row CollectableRow) (T, error)) (T, error) {
	panic("stub")
}
func RowToStructByName[T any](row CollectableRow) (T, error) { panic("stub") }
func RowTo[T any](row CollectableRow) (T, error)             { panic("stub") }

type CollectableRow interface {
	Scan(dest ...any) error
	Values() ([]any, error)
	RawValues() [][]byte
}

// ConnPool is named by catalog rows written for an older pgx; this type has
// the same query methods, with the SQL at the positions the rows give.
type ConnPool struct{}

func (p *ConnPool) Exec(sql string, arguments ...any) (pgconn.CommandTag, error) { panic("stub") }
func (p *ConnPool) Query(sql string, args ...any) (Rows, error)                  { panic("stub") }
func (p *ConnPool) QueryRow(sql string, args ...any) Row                         { panic("stub") }
func (p *ConnPool) Prepare(ctx context.Context, name, sql string) (*pgconn.StatementDescription, error) {
	panic("stub")
}
