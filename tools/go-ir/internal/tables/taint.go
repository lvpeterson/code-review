package tables

import (
	"fmt"
	"strconv"
	"strings"
)

// Taint is the taint catalog: the top-level "taint" object of go_tables.json. It is data only; the
// Python reader (languages/go/tables.py) applies the same lookup rules.
//
// A row is a matcher {Pkg, Recv, Name} plus the fields of its section. Pkg is an import path that also
// matches its /vN forms; Recv is the type that DECLARES the method, without "*" (nil for a function or a
// package-level name); Name is exact. Only propagators use "*" (package-wide). Argument indexes are
// 0-based and exclude the receiver; -1 means every variadic argument.
type Taint struct {
	Sources     []Row                                  `json:"sources"`
	Sinks       []Row                                  `json:"sinks"`
	Conversions []Row                                  `json:"conversions"`
	Sanitizers  []Row                                  `json:"sanitizers"`
	Propagators []Row                                  `json:"propagators"`
	Identity    []Row                                  `json:"identity"`
	DataAccess  DataAccess                             `json:"data_access"`
	Persist     []Row                                  `json:"persist"`
	Serializers []Row                                  `json:"serializers"`
	index       map[string]map[string]map[rowKey][]int // section -> import path -> matcher -> row numbers, in file order
}

// DataAccess lists the object_id sinks and the repository method name prefixes.
type DataAccess struct {
	Matchers           []Row    `json:"matchers"`
	RepositoryPrefixes []string `json:"repository_prefixes"`
}

// Row is one catalog entry. Only the fields of its section are set; the rest keep their zero values.
type Row struct {
	Pkg  string  `json:"pkg"`
	Recv *string `json:"recv"`
	Name string  `json:"name"`

	// sources and identity
	Kind     string `json:"kind"`   // sources: request | outbound
	Yields   string `json:"yields"` // result | field | arg:<n> (the pointee of argument n)
	KeyArg   *int   `json:"key_arg"`
	ObjectID bool   `json:"object_id"` // sources: a path-parameter read

	// sinks and conversions
	Class       string `json:"class"`
	Args        []int  `json:"args"` // also data_access, persist and serializers
	When        string `json:"when"` // always | string_only | html_response | response_writer | shell_aware | interface_target
	WriterArg   *int   `json:"writer_arg"`
	TargetArg   *int   `json:"target_arg"`
	RecvTainted bool   `json:"recv_tainted"`
	// QueryArg (sinks with when limit_arg): the argument that holds the constant SQL text; args names the variadic
	// parameter whose element at a LIMIT placeholder is the sink.
	QueryArg *int `json:"query_arg"`

	// sanitizers
	Result *int     `json:"result"`
	Cleans []string `json:"cleans"`

	// identity: err_or_valid means the value is identity only where a check for success (err == nil, or
	// token.Valid) dominates its use
	VerifiedBy string `json:"verified_by"`

	// MaxMajor and MinMajor limit a version-less row: it matches a path whose major version V satisfies
	// MinMajor <= V <= MaxMajor. An unversioned path is major 1; a path with a /vM element is major M.
	// Nil means no limit on that side.
	MaxMajor *int `json:"max_major"`
	MinMajor *int `json:"min_major"`

	Comment string `json:"$comment"`
}

// inRange reports whether the row's version limits admit a path of the given major version.
func (r *Row) inRange(major int) bool {
	return (r.MinMajor == nil || *r.MinMajor <= major) && (r.MaxMajor == nil || major <= *r.MaxMajor)
}

// Sections lists the section names Match accepts.
var Sections = []string{"sources", "sinks", "conversions", "sanitizers", "propagators", "identity",
	"data_access", "persist", "serializers"}

type rowKey struct {
	hasRecv    bool
	recv, name string
}

func keyOf(r *Row) rowKey {
	if r.Recv == nil {
		return rowKey{name: r.Name}
	}
	return rowKey{hasRecv: true, recv: *r.Recv, name: r.Name}
}

func (t *Taint) rows(section string) ([]Row, bool) {
	switch section {
	case "sources":
		return t.Sources, true
	case "sinks":
		return t.Sinks, true
	case "conversions":
		return t.Conversions, true
	case "sanitizers":
		return t.Sanitizers, true
	case "propagators":
		return t.Propagators, true
	case "identity":
		return t.Identity, true
	case "data_access":
		return t.DataAccess.Matchers, true
	case "persist":
		return t.Persist, true
	case "serializers":
		return t.Serializers, true
	}
	return nil, false
}

// buildIndex is called once by Read, before the Taint is shared. A Taint built by hand has no index and
// Match scans its rows instead, which gives the same answers more slowly.
func (t *Taint) buildIndex() {
	t.index = map[string]map[string]map[rowKey][]int{}
	for _, sec := range Sections {
		rows, _ := t.rows(sec)
		byPkg := map[string]map[rowKey][]int{}
		for i := range rows {
			m := byPkg[rows[i].Pkg]
			if m == nil {
				m = map[rowKey][]int{}
				byPkg[rows[i].Pkg] = m
			}
			m[keyOf(&rows[i])] = append(m[keyOf(&rows[i])], i)
		}
		t.index[sec] = byPkg
	}
}

// IsVersionElement reports whether a path element is a Go module major-version suffix: v2, v3, ... v10
// (never v0, v1, v01 or v2x).
func IsVersionElement(e string) bool {
	if len(e) < 2 || e[0] != 'v' || e == "v1" || e[1] == '0' {
		return false
	}
	for i := 1; i < len(e); i++ {
		if e[i] < '0' || e[i] > '9' {
			return false
		}
	}
	return true
}

// PkgCandidates returns the import path itself, then the same path with one /vN element removed (each
// in turn). A catalog row written without a version therefore matches every major version of its
// package, including a version that comes before a subpackage (mongo-driver/v2/mongo). A path without a
// /vN element (gopkg.in/yaml.v2) matches only itself: there is no plain prefix matching.
func PkgCandidates(importPath string) []string {
	parts := strings.Split(importPath, "/")
	out := []string{importPath}
	for i := 1; i < len(parts); i++ {
		if !IsVersionElement(parts[i]) {
			continue
		}
		cand := strings.Join(append(append([]string{}, parts[:i]...), parts[i+1:]...), "/")
		dup := false
		for _, o := range out {
			dup = dup || o == cand
		}
		if !dup {
			out = append(out, cand)
		}
	}
	return out
}

// candidateMajors is PkgCandidates with the major version each candidate stands for: the path itself
// carries its own major (the first /vN element, else 1); a candidate made by removing /vN stands for
// major N. A row's MaxMajor is compared with this number.
func candidateMajors(importPath string) (paths []string, majors []int) {
	parts := strings.Split(importPath, "/")
	own := 1
	for _, p := range parts[1:] {
		if IsVersionElement(p) {
			own, _ = strconv.Atoi(p[1:])
			break
		}
	}
	paths, majors = []string{importPath}, []int{own}
	for i := 1; i < len(parts); i++ {
		if !IsVersionElement(parts[i]) {
			continue
		}
		cand := strings.Join(append(append([]string{}, parts[:i]...), parts[i+1:]...), "/")
		dup := false
		for _, o := range paths {
			dup = dup || o == cand
		}
		if !dup {
			n, _ := strconv.Atoi(parts[i][1:])
			paths, majors = append(paths, cand), append(majors, n)
		}
	}
	return paths, majors
}

// Match returns the first catalog row of one section for an API, or false (see MatchAll for the rest).
// recv is the type that declares the method, without "*"; "" means a function. Rows on the exact import
// path win over version-less rows; within one path an exact name wins over the "*" rows of a
// package-wide propagator. A call whose package is unknown (pkg == "") matches nothing: use MatchByName
// and report a name-only match. An unknown section matches nothing (the Python reader raises KeyError).
func (t *Taint) Match(section, pkg, recv, name string) (Row, bool) {
	rows := t.MatchAll(section, pkg, recv, name)
	if len(rows) == 0 {
		return Row{}, false
	}
	return rows[0], true
}

// MatchAll returns every row of the best-matching tier, in file order. Only sinks (one row per class and
// condition) and identity (one row per yields) may list one API several times, and any section may list it
// again for a different version range (the ranges of one key never overlap). A row with MaxMajor N is
// skipped for a path of a later major version, a row with MinMajor N for an earlier one (an unversioned
// path is major 1), and the lookup falls through to the next name tier and the next candidate path.
func (t *Taint) MatchAll(section, pkg, recv, name string) []Row {
	rows, ok := t.rows(section)
	if !ok || pkg == "" {
		return nil
	}
	want := rowKey{hasRecv: recv != "", recv: recv, name: name}
	tries := []rowKey{want, {hasRecv: want.hasRecv, recv: recv, name: "*"}, {hasRecv: true, recv: "*", name: "*"}}
	paths, majors := candidateMajors(pkg)
	for pi, path := range paths {
		for _, k := range tries {
			var out []Row
			add := func(r Row) {
				if r.inRange(majors[pi]) {
					out = append(out, r)
				}
			}
			if t.index != nil {
				for _, i := range t.index[section][path][k] {
					add(rows[i])
				}
			} else {
				for i := range rows {
					if rows[i].Pkg == path && keyOf(&rows[i]) == k {
						add(rows[i])
					}
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	return nil
}

// MatchByName returns every row of a section whose type and name equal the arguments, in any package
// ("*" rows excluded), in file order. It is for calls whose package did not resolve.
func (t *Taint) MatchByName(section, recv, name string) []Row {
	rows, _ := t.rows(section)
	var out []Row
	for i := range rows {
		r := &rows[i]
		if r.Name != name || r.Name == "*" {
			continue
		}
		if (r.Recv == nil && recv == "") || (r.Recv != nil && *r.Recv == recv) {
			out = append(out, *r)
		}
	}
	return out
}

// Validate checks every row's version limits: each must be at least 1 and MinMajor must not exceed MaxMajor.
// Read calls it before the index is built.
func (t *Taint) Validate() error {
	for _, sec := range Sections {
		rows, _ := t.rows(sec)
		for i := range rows {
			r := &rows[i]
			for _, l := range []struct {
				name string
				v    *int
			}{{"min_major", r.MinMajor}, {"max_major", r.MaxMajor}} {
				if l.v != nil && *l.v < 1 {
					return fmt.Errorf("%s row %s %s.%s: %s must be at least 1, got %d", sec, r.Pkg, derefOr(r.Recv), r.Name, l.name, *l.v)
				}
			}
			if r.MinMajor != nil && r.MaxMajor != nil && *r.MinMajor > *r.MaxMajor {
				return fmt.Errorf("%s row %s %s.%s: min_major %d is above max_major %d", sec, r.Pkg, derefOr(r.Recv), r.Name, *r.MinMajor, *r.MaxMajor)
			}
		}
	}
	return nil
}

func derefOr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
