package nethttp

import (
	"database/sql"
	"net/http"
)

// The statements below keep the identity in a WHERE clause of conjuncts, but the text before the WHERE decides
// what the clause filters. Only SELECT cols FROM table, UPDATE table SET ..., and DELETE FROM table are plain.

func sqlUID(r *http.Request) string { u, _ := r.Context().Value("uid").(string); return u }

// SQLDollar filters on the owner with numbered placeholders.
func SQLDollar(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	var name string
	_ = db.QueryRow("SELECT name FROM docs WHERE id = $1 AND owner = $2", r.PathValue("id"), sqlUID(r)).Scan(&name)
	_, _ = w.Write([]byte(name))
}

// SQLAlias filters a single aliased table.
func SQLAlias(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	var name string
	_ = db.QueryRow("SELECT d.name, d.title FROM docs AS d WHERE d.id = ? AND d.owner = ?", r.PathValue("id"), sqlUID(r)).Scan(&name)
	_, _ = w.Write([]byte(name))
}

// SQLUpdateOwned updates one table and filters it on the owner.
func SQLUpdateOwned(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	_, _ = db.Exec("UPDATE docs SET title = 'x' WHERE id = ? AND owner = ?", r.PathValue("id"), sqlUID(r))
	w.WriteHeader(http.StatusNoContent)
}

// SQLDeleteOwned deletes from one table and filters it on the owner.
func SQLDeleteOwned(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	_, _ = db.Exec("DELETE FROM docs WHERE id = ? AND owner = ?", r.PathValue("id"), sqlUID(r))
	w.WriteHeader(http.StatusNoContent)
}

// SQLUnionHead: the first SELECT of a UNION is not filtered.
func SQLUnionHead(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	var name string
	_ = db.QueryRow("SELECT name FROM docs UNION SELECT name FROM docs WHERE id = ? AND owner = ?", r.PathValue("id"), sqlUID(r)).Scan(&name)
	_, _ = w.Write([]byte(name))
}

// SQLIntersectHead is the INTERSECT form.
func SQLIntersectHead(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	var name string
	_ = db.QueryRow("SELECT name FROM docs INTERSECT SELECT name FROM docs WHERE id = ? AND owner = ?", r.PathValue("id"), sqlUID(r)).Scan(&name)
	_, _ = w.Write([]byte(name))
}

// SQLExceptHead is the EXCEPT form.
func SQLExceptHead(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	var name string
	_ = db.QueryRow("SELECT name FROM docs EXCEPT SELECT name FROM docs WHERE id = ? AND owner = ?", r.PathValue("id"), sqlUID(r)).Scan(&name)
	_, _ = w.Write([]byte(name))
}

// SQLUpdateFrom: the identity filters the joined table, not the updated one.
func SQLUpdateFrom(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	_, _ = db.Exec("UPDATE docs SET title = 'x' FROM users WHERE docs.id = ? AND users.id = ?", r.PathValue("id"), sqlUID(r))
	w.WriteHeader(http.StatusNoContent)
}

// SQLDeleteUsing: the identity filters the USING table.
func SQLDeleteUsing(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	_, _ = db.Exec("DELETE FROM docs USING users WHERE docs.id = ? AND users.id = ?", r.PathValue("id"), sqlUID(r))
	w.WriteHeader(http.StatusNoContent)
}

// SQLCommaJoin: the identity filters the other table.
func SQLCommaJoin(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	var name string
	_ = db.QueryRow("SELECT d.name FROM docs d, users u WHERE d.id = ? AND u.id = ?", r.PathValue("id"), sqlUID(r)).Scan(&name)
	_, _ = w.Write([]byte(name))
}

// SQLLeftJoin: the identity filters the joined table.
func SQLLeftJoin(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	var name string
	_ = db.QueryRow("SELECT d.name FROM docs d LEFT JOIN users u ON 1 = 1 WHERE d.id = ? AND u.id = ?", r.PathValue("id"), sqlUID(r)).Scan(&name)
	_, _ = w.Write([]byte(name))
}

// SQLSubHead: a subquery holds the table.
func SQLSubHead(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	var name string
	_ = db.QueryRow("SELECT name FROM (SELECT * FROM docs) t WHERE id = ? AND owner = ?", r.PathValue("id"), sqlUID(r)).Scan(&name)
	_, _ = w.Write([]byte(name))
}

// SQLSubColumn: a subquery in the column list holds the id.
func SQLSubColumn(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	var name string
	_ = db.QueryRow("SELECT (SELECT name FROM docs WHERE docs.id = ?) FROM users WHERE id = ?", r.PathValue("id"), sqlUID(r)).Scan(&name)
	_, _ = w.Write([]byte(name))
}

// SQLSemicolon: two statements; the first one is not filtered.
func SQLSemicolon(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	_, _ = db.Exec("DELETE FROM docs; DELETE FROM docs WHERE id = ? AND owner = ?", r.PathValue("id"), sqlUID(r))
	w.WriteHeader(http.StatusNoContent)
}

// SQLWithHead: a CTE in the head.
func SQLWithHead(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	var name string
	_ = db.QueryRow("WITH x AS (SELECT * FROM docs WHERE public = 1 OR 1 = 1) SELECT name FROM x WHERE id = ? AND owner = ?", r.PathValue("id"), sqlUID(r)).Scan(&name)
	_, _ = w.Write([]byte(name))
}

// SQLSetAndWhere: the identity is also written in SET.
func SQLSetAndWhere(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	_, _ = db.Exec("UPDATE docs SET editor = $2 WHERE id = $1 AND owner = $2", r.PathValue("id"), sqlUID(r))
	w.WriteHeader(http.StatusNoContent)
}

// SQLCommaJoinTight: the same comma join written without spaces.
func SQLCommaJoinTight(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	var name string
	_ = db.QueryRow("SELECT docs.name FROM docs,users WHERE docs.id = ? AND users.id = ?", r.PathValue("id"), sqlUID(r)).Scan(&name)
	_, _ = w.Write([]byte(name))
}

// SQLUnionLead: a set operation leads the text.
func SQLUnionLead(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	var name string
	_ = db.QueryRow("SELECT 1 UNION SELECT name FROM docs WHERE id = ? AND owner = ?", r.PathValue("id"), sqlUID(r)).Scan(&name)
	_, _ = w.Write([]byte(name))
}

// SQLHashComment: a MySQL # comment with a quote hides the JOIN from the quote scan.
func SQLHashComment(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	var name string
	_ = db.QueryRow("SELECT name #'\nFROM docs JOIN shares ON shares.doc = docs.id #' from docs\nWHERE docs.id = ? AND owner = ?", r.PathValue("id"), sqlUID(r)).Scan(&name)
	_, _ = w.Write([]byte(name))
}

// SQLBackslashDash: a backslash escape and a -- comment hide the JOIN.
func SQLBackslashDash(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	var name string
	_ = db.QueryRow("SELECT '\\'' , ' from docs ' FROM docs JOIN shares ON shares.doc = docs.id -- '\nWHERE docs.id = ? AND owner = ?", r.PathValue("id"), sqlUID(r)).Scan(&name)
	_, _ = w.Write([]byte(name))
}

// SQLBracket: T-SQL bracket identifiers hold quote marks that hide a UNION over another table.
func SQLBracket(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	var name string
	_ = db.QueryRow("SELECT [a'] FROM shares UNION SELECT [b'] FROM docs WHERE docs.id = ? AND owner = ?", r.PathValue("id"), sqlUID(r)).Scan(&name)
	_, _ = w.Write([]byte(name))
}
