// Declaration-only stand-in for github.com/Masterminds/squirrel, written from
// its public API. Bodies panic. Used only when the real package is absent.
package squirrel

import "database/sql"

type Sqlizer interface {
	ToSql() (string, []interface{}, error)
}

type BaseRunner interface {
	Exec(query string, args ...interface{}) (sql.Result, error)
	Query(query string, args ...interface{}) (*sql.Rows, error)
}

type RowScanner interface {
	Scan(...interface{}) error
}

type PlaceholderFormat interface {
	ReplacePlaceholders(sql string) (string, error)
}

var (
	Question PlaceholderFormat
	Dollar   PlaceholderFormat
	Colon    PlaceholderFormat
	AtP      PlaceholderFormat
)

var StatementBuilder StatementBuilderType

type Eq map[string]interface{}
type NotEq map[string]interface{}
type Lt map[string]interface{}
type LtOrEq map[string]interface{}
type Gt map[string]interface{}
type GtOrEq map[string]interface{}
type Like map[string]interface{}
type NotLike map[string]interface{}
type And []Sqlizer
type Or []Sqlizer

func (e Eq) ToSql() (string, []interface{}, error)      { panic("stub") }
func (e NotEq) ToSql() (string, []interface{}, error)   { panic("stub") }
func (e Lt) ToSql() (string, []interface{}, error)      { panic("stub") }
func (e LtOrEq) ToSql() (string, []interface{}, error)  { panic("stub") }
func (e Gt) ToSql() (string, []interface{}, error)      { panic("stub") }
func (e GtOrEq) ToSql() (string, []interface{}, error)  { panic("stub") }
func (e Like) ToSql() (string, []interface{}, error)    { panic("stub") }
func (e NotLike) ToSql() (string, []interface{}, error) { panic("stub") }
func (a And) ToSql() (string, []interface{}, error)     { panic("stub") }
func (o Or) ToSql() (string, []interface{}, error)      { panic("stub") }

type expr struct{}

func (e expr) ToSql() (string, []interface{}, error) { panic("stub") }

type aliasExpr struct{}

func (e aliasExpr) ToSql() (string, []interface{}, error) { panic("stub") }

type concatExpr []interface{}

func (e concatExpr) ToSql() (string, []interface{}, error) { panic("stub") }

func Select(columns ...string) SelectBuilder       { panic("stub") }
func Insert(into string) InsertBuilder             { panic("stub") }
func Replace(into string) InsertBuilder            { panic("stub") }
func Update(table string) UpdateBuilder            { panic("stub") }
func Delete(from string) DeleteBuilder             { panic("stub") }
func Expr(sql string, args ...interface{}) Sqlizer { panic("stub") }
func Case(what ...interface{}) CaseBuilder         { panic("stub") }
func Alias(expr Sqlizer, alias string) Sqlizer     { panic("stub") }
func ConcatExpr(parts ...interface{}) Sqlizer      { panic("stub") }

type SelectBuilder struct{ _ int }

func (b SelectBuilder) Column(column interface{}, args ...interface{}) SelectBuilder   { panic("stub") }
func (b SelectBuilder) Columns(columns ...string) SelectBuilder                        { panic("stub") }
func (b SelectBuilder) From(from string) SelectBuilder                                 { panic("stub") }
func (b SelectBuilder) FromSelect(from SelectBuilder, alias string) SelectBuilder      { panic("stub") }
func (b SelectBuilder) Join(join string, rest ...interface{}) SelectBuilder            { panic("stub") }
func (b SelectBuilder) InnerJoin(join string, rest ...interface{}) SelectBuilder       { panic("stub") }
func (b SelectBuilder) LeftJoin(join string, rest ...interface{}) SelectBuilder        { panic("stub") }
func (b SelectBuilder) RightJoin(join string, rest ...interface{}) SelectBuilder       { panic("stub") }
func (b SelectBuilder) CrossJoin(join string, rest ...interface{}) SelectBuilder       { panic("stub") }
func (b SelectBuilder) JoinClause(pred interface{}, args ...interface{}) SelectBuilder { panic("stub") }
func (b SelectBuilder) Where(pred interface{}, args ...interface{}) SelectBuilder      { panic("stub") }
func (b SelectBuilder) Having(pred interface{}, rest ...interface{}) SelectBuilder     { panic("stub") }
func (b SelectBuilder) GroupBy(groupBys ...string) SelectBuilder                       { panic("stub") }
func (b SelectBuilder) OrderBy(orderBys ...string) SelectBuilder                       { panic("stub") }
func (b SelectBuilder) OrderByClause(pred interface{}, args ...interface{}) SelectBuilder {
	panic("stub")
}
func (b SelectBuilder) Options(options ...string) SelectBuilder              { panic("stub") }
func (b SelectBuilder) Prefix(sql string, args ...interface{}) SelectBuilder { panic("stub") }
func (b SelectBuilder) Suffix(sql string, args ...interface{}) SelectBuilder { panic("stub") }
func (b SelectBuilder) Limit(limit uint64) SelectBuilder                     { panic("stub") }
func (b SelectBuilder) Offset(offset uint64) SelectBuilder                   { panic("stub") }
func (b SelectBuilder) Distinct() SelectBuilder                              { panic("stub") }
func (b SelectBuilder) RunWith(runner BaseRunner) SelectBuilder              { panic("stub") }
func (b SelectBuilder) PlaceholderFormat(f PlaceholderFormat) SelectBuilder  { panic("stub") }
func (b SelectBuilder) ToSql() (string, []interface{}, error)                { panic("stub") }
func (b SelectBuilder) Exec() (sql.Result, error)                            { panic("stub") }
func (b SelectBuilder) Query() (*sql.Rows, error)                            { panic("stub") }
func (b SelectBuilder) QueryRow() RowScanner                                 { panic("stub") }

type InsertBuilder struct{ _ int }

func (b InsertBuilder) Columns(columns ...string) InsertBuilder              { panic("stub") }
func (b InsertBuilder) Into(from string) InsertBuilder                       { panic("stub") }
func (b InsertBuilder) Options(options ...string) InsertBuilder              { panic("stub") }
func (b InsertBuilder) Prefix(sql string, args ...interface{}) InsertBuilder { panic("stub") }
func (b InsertBuilder) Suffix(sql string, args ...interface{}) InsertBuilder { panic("stub") }
func (b InsertBuilder) SetMap(clauses map[string]interface{}) InsertBuilder  { panic("stub") }
func (b InsertBuilder) Values(values ...interface{}) InsertBuilder           { panic("stub") }
func (b InsertBuilder) Select(sb SelectBuilder) InsertBuilder                { panic("stub") }
func (b InsertBuilder) RunWith(runner BaseRunner) InsertBuilder              { panic("stub") }
func (b InsertBuilder) PlaceholderFormat(f PlaceholderFormat) InsertBuilder  { panic("stub") }
func (b InsertBuilder) ToSql() (string, []interface{}, error)                { panic("stub") }
func (b InsertBuilder) Exec() (sql.Result, error)                            { panic("stub") }

type UpdateBuilder struct{ _ int }

func (b UpdateBuilder) Table(table string) UpdateBuilder                          { panic("stub") }
func (b UpdateBuilder) Set(column string, value interface{}) UpdateBuilder        { panic("stub") }
func (b UpdateBuilder) SetMap(clauses map[string]interface{}) UpdateBuilder       { panic("stub") }
func (b UpdateBuilder) From(from string) UpdateBuilder                            { panic("stub") }
func (b UpdateBuilder) FromSelect(from SelectBuilder, alias string) UpdateBuilder { panic("stub") }
func (b UpdateBuilder) Where(pred interface{}, args ...interface{}) UpdateBuilder { panic("stub") }
func (b UpdateBuilder) OrderBy(orderBys ...string) UpdateBuilder                  { panic("stub") }
func (b UpdateBuilder) Prefix(sql string, args ...interface{}) UpdateBuilder      { panic("stub") }
func (b UpdateBuilder) Suffix(sql string, args ...interface{}) UpdateBuilder      { panic("stub") }
func (b UpdateBuilder) Limit(limit uint64) UpdateBuilder                          { panic("stub") }
func (b UpdateBuilder) Offset(offset uint64) UpdateBuilder                        { panic("stub") }
func (b UpdateBuilder) RunWith(runner BaseRunner) UpdateBuilder                   { panic("stub") }
func (b UpdateBuilder) PlaceholderFormat(f PlaceholderFormat) UpdateBuilder       { panic("stub") }
func (b UpdateBuilder) ToSql() (string, []interface{}, error)                     { panic("stub") }
func (b UpdateBuilder) Exec() (sql.Result, error)                                 { panic("stub") }

type DeleteBuilder struct{ _ int }

func (b DeleteBuilder) From(from string) DeleteBuilder                            { panic("stub") }
func (b DeleteBuilder) Where(pred interface{}, args ...interface{}) DeleteBuilder { panic("stub") }
func (b DeleteBuilder) OrderBy(orderBys ...string) DeleteBuilder                  { panic("stub") }
func (b DeleteBuilder) Prefix(sql string, args ...interface{}) DeleteBuilder      { panic("stub") }
func (b DeleteBuilder) Suffix(sql string, args ...interface{}) DeleteBuilder      { panic("stub") }
func (b DeleteBuilder) Limit(limit uint64) DeleteBuilder                          { panic("stub") }
func (b DeleteBuilder) Offset(offset uint64) DeleteBuilder                        { panic("stub") }
func (b DeleteBuilder) RunWith(runner BaseRunner) DeleteBuilder                   { panic("stub") }
func (b DeleteBuilder) PlaceholderFormat(f PlaceholderFormat) DeleteBuilder       { panic("stub") }
func (b DeleteBuilder) ToSql() (string, []interface{}, error)                     { panic("stub") }
func (b DeleteBuilder) Exec() (sql.Result, error)                                 { panic("stub") }

type CaseBuilder struct{ _ int }

func (b CaseBuilder) What(e interface{}) CaseBuilder                      { panic("stub") }
func (b CaseBuilder) When(when interface{}, then interface{}) CaseBuilder { panic("stub") }
func (b CaseBuilder) Else(expr interface{}) CaseBuilder                   { panic("stub") }
func (b CaseBuilder) ToSql() (string, []interface{}, error)               { panic("stub") }

type StatementBuilderType struct{ _ int }

func (b StatementBuilderType) Select(columns ...string) SelectBuilder { panic("stub") }
func (b StatementBuilderType) Insert(into string) InsertBuilder       { panic("stub") }
func (b StatementBuilderType) Replace(into string) InsertBuilder      { panic("stub") }
func (b StatementBuilderType) Update(table string) UpdateBuilder      { panic("stub") }
func (b StatementBuilderType) Delete(from string) DeleteBuilder       { panic("stub") }
func (b StatementBuilderType) Where(pred interface{}, args ...interface{}) StatementBuilderType {
	panic("stub")
}
func (b StatementBuilderType) PlaceholderFormat(f PlaceholderFormat) StatementBuilderType {
	panic("stub")
}
func (b StatementBuilderType) RunWith(runner BaseRunner) StatementBuilderType { panic("stub") }
