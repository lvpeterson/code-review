// Declaration-only stand-in for gorm.io/gorm/clause, written from its public
// API. Bodies panic. Used only when the real package is absent.
package clause

type Expression interface {
	Build(builder Builder)
}

type Builder interface {
	WriteString(string) (int, error)
	WriteByte(byte) error
}

type Expr struct {
	SQL                string
	Vars               []interface{}
	WithoutParentheses bool
}

func (expr Expr) Build(builder Builder) { panic("stub") }

type Column struct {
	Table string
	Name  string
	Alias string
	Raw   bool
}

type OrderByColumn struct {
	Column  Column
	Desc    bool
	Reorder bool
}

type OnConflict struct {
	Columns   []Column
	DoNothing bool
	UpdateAll bool
}

func (c OnConflict) Build(builder Builder) { panic("stub") }

type Where struct {
	Exprs []Expression
}

func (w Where) Build(builder Builder) { panic("stub") }
