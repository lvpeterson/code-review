// Declaration-only stand-in for github.com/jackc/pgx/v5/pgconn, written from
// its public API. Bodies panic. Used only when the real package is absent.
package pgconn

type CommandTag struct{}

func (ct CommandTag) RowsAffected() int64 { panic("stub") }
func (ct CommandTag) String() string      { panic("stub") }
func (ct CommandTag) Insert() bool        { panic("stub") }
func (ct CommandTag) Update() bool        { panic("stub") }
func (ct CommandTag) Delete() bool        { panic("stub") }
func (ct CommandTag) Select() bool        { panic("stub") }

type StatementDescription struct {
	Name string
	SQL  string
}

type PgError struct {
	Severity string
	Code     string
	Message  string
}

func (pe *PgError) Error() string { panic("stub") }
