package routes

import (
	"go/ast"
	"go/types"
	"strconv"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/appsec-review/go-ir/internal/facts"
	"github.com/appsec-review/go-ir/internal/mw"
)

type mwKey struct {
	body *ast.BlockStmt
	fw   string
}

// classifyRef fills behaviour, reads_credentials and reason of a middleware
// reference whose body is in the program. A reference that already carries a
// behaviour or reason, and one whose body is not in the program (a library
// middleware, an unresolved name), is left untouched: its behaviour stays null
// for the Python side to settle from the catalog.
func (s *scan) classifyRef(ref *mwRef, body *ast.BlockStmt, fn *types.Func, pi *pkgInfo, fw string) {
	if ref.Behaviour != nil || ref.Reason != nil || body == nil || pi == nil {
		return
	}
	if s.syntaxBroken(pi, body) {
		unknown, reason := "unknown", "middleware source has syntax errors"
		ref.Behaviour, ref.Reason = &unknown, &reason
		return
	}
	key := mwKey{body, fw}
	if s.mwMemo == nil {
		s.mwMemo = map[mwKey]mw.Result{}
	}
	res, ok := s.mwMemo[key]
	if !ok {
		res = mw.Classify(body, fn, pi.pp, s.prog, s.t, fw)
		s.mwMemo[key] = res
	}
	if res.Behaviour == "" {
		return
	}
	b := res.Behaviour
	ref.Behaviour = &b
	ref.ReadsCredentials = res.ReadsCredentials
	ref.FailOpen = res.FailOpen
	if res.Reason != "" {
		r := res.Reason
		ref.Reason = &r
	}
}

// classifyHandler fills handler_auth, response_kind and extra_params of a
// route from the handler declaration or literal. A handler that is not in the
// program, or whose syntax is broken, stays "unknown".
func (s *scan) classifyHandler(f *facts.Route, hnode ast.Node, c *fnCtx, fw string) {
	var body *ast.BlockStmt
	var fn *types.Func
	// the handler body is typed by its own package, which is not the
	// registration site's when the handler lives elsewhere; when that package
	// cannot be found the handler is not analysed (unknown)
	var pi *pkgInfo
	if fi := s.fileOfPos(hnode.Pos()); fi != nil {
		pi = fi.pkg
	}
	switch x := hnode.(type) {
	case *ast.FuncDecl:
		body = x.Body
		if fi := s.fnByDecl[x]; fi != nil {
			fn = fi.obj
		}
	case *ast.FuncLit:
		body = x.Body
	}
	if body == nil || pi == nil {
		return
	}
	if s.syntaxBroken(pi, hnode) {
		return
	}
	f.HandlerAuth = mw.ClassifyHandler(body, fn, pi.pp, s.prog, s.t, fw)
	info := pi.info
	if k := mw.ResponseKind(body, info); k != "" {
		f.ResponseKind = &k
	}
	f.ExtraParams = mw.ExtraParams(body, info)
}

// syntaxBroken: the parser reported an error inside n (by position), or
// recovered from one with a placeholder node.
func (s *scan) syntaxBroken(pi *pkgInfo, n ast.Node) bool {
	if hasBadNode(n) {
		return true
	}
	if pi == nil || pi.pp == nil {
		return false
	}
	tf := s.fset.File(n.Pos())
	if tf == nil {
		return false
	}
	first, last := s.fset.PositionFor(n.Pos(), false).Line, s.fset.PositionFor(n.End(), false).Line
	prefix := tf.Name() + ":"
	for _, e := range pi.pp.Errors {
		if e.Kind != packages.ParseError || !strings.HasPrefix(e.Pos, prefix) {
			continue
		}
		rest := strings.Split(strings.TrimPrefix(e.Pos, prefix), ":")
		if line, err := strconv.Atoi(rest[0]); err == nil && line >= first && line <= last {
			return true
		}
	}
	return false
}

// hasBadNode: the parser recovered from a syntax error inside n.
func hasBadNode(n ast.Node) bool {
	bad := false
	ast.Inspect(n, func(x ast.Node) bool {
		switch x.(type) {
		case *ast.BadStmt, *ast.BadExpr, *ast.BadDecl:
			bad = true
		}
		return !bad
	})
	return bad
}
