package routes

import (
	"go/ast"
	"go/token"
	"go/types"
	"sort"

	"github.com/appsec-review/go-ir/internal/facts"
)

func sortStrings(s []string) { sort.Strings(s) }

type routeRec struct {
	f   facts.Route
	ro  *router
	seq *int
	ord int
}

type useRec struct {
	f    facts.MiddlewareUse
	ro   *router
	seq  *int
	cond bool
	ord  int
}

type wrapRec struct {
	f    facts.RootWrapper
	ro   *router
	cond bool
	ord  int
}

// event is one registration (route, use, wrapper) whose order and condition
// depend on the path the walk reached it by.
type event struct {
	ro       *router
	fn       *funcInfo
	local    bool
	nullSeq  bool
	condPath bool
	visits   int
	seq      int
	route    *routeRec
	use      *useRec
	wrap     *wrapRec
}

// onServe handles http.ListenAndServe(addr, h) and srv.ListenAndServe() with
// the handler h: wrappers around a router become a root wrapper of it (an empty
// one when the router is served bare). A nil handler (no handler expression at
// all: an http.Server whose Handler is unset, or an explicit nil) is the default
// mux served bare; it resolves the router the package-level HandleFunc routes use.
func (s *scan) onServe(call *ast.CallExpr, handler ast.Expr, c *fnCtx, st wstate) {
	var terminal ast.Expr
	var wrappers []*ast.CallExpr
	var ro *router
	if handler == nil {
		ro = s.defaultMuxRouter(call, c)
	} else {
		terminal, wrappers, _, ro = s.unwrapRouter(handler, c, 0)
	}
	for _, w := range wrappers {
		if s.ambig[w] {
			st.cond = true
		}
	}
	if ro == nil && terminal != nil && isNilIdent(terminal) {
		ro = s.defaultMuxRouter(call, c)
	}
	if ro == nil {
		return
	}
	refs := s.wrapperRefs(wrappers, c, ro.resolution, ro.fw)
	if refs == nil {
		// served bare: recorded with an empty middleware list, so a router that is
		// also served through a wrapper is not taken as protected by the wrapper alone
		refs = []mwRef{}
	}
	s.addWrapper(call, ro, refs, c, st)
}

func (s *scan) addWrapper(call *ast.CallExpr, ro *router, refs []mwRef, c *fnCtx, st wstate) *wrapRec {
	file, line := s.loc(call.Pos())
	rec := &wrapRec{f: facts.RootWrapper{Middleware: refs, File: file, Line: line}, ro: ro, ord: len(s.wrappers)}
	s.wrappers = append(s.wrappers, rec)
	ev := s.newEvent(ro, c, st)
	ev.wrap = rec
	s.addEvent(call, ev)
	return rec
}

// isHTTPServer reports whether e is a net/http Server value.
func (s *scan) isHTTPServer(e ast.Expr, c *fnCtx) bool {
	if t := c.pkg.info.TypeOf(e); validType(t) {
		t = types.Unalias(t)
		if p, ok := t.(*types.Pointer); ok {
			t = types.Unalias(p.Elem())
		}
		n, ok := t.(*types.Named)
		return ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "net/http" && n.Obj().Name() == "Server"
	}
	return s.serverLiteral(e, c, 0) != nil
}

// serverLiteral finds the http.Server composite literal a value is built from.
func (s *scan) serverLiteral(e ast.Expr, c *fnCtx, depth int) *ast.CompositeLit {
	if depth > 4 {
		return nil
	}
	switch x := unparen(e).(type) {
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			return s.serverLiteral(x.X, c, depth+1)
		}
	case *ast.CompositeLit:
		if sel, ok := x.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "Server" &&
			frameworkFor(s.t, s.pkgPathOf(sel.X, c)) == "net_http" {
			return x
		}
	case *ast.Ident:
		if rhs := s.singleAssign(x, c); rhs != nil {
			return s.serverLiteral(rhs, c, depth+1)
		}
	}
	return nil
}

type handlerWrite struct {
	expr ast.Expr
	cond bool
}

// serverHandlers are the values a server's Handler gets: the keyed field of
// its literal and every `srv.Handler = h` in the function, each with whether
// it sits in a branch. known is false when the server is not built here. A
// handlerWrite with a nil expr is the default mux served bare.
func (s *scan) serverHandlers(e ast.Expr, c *fnCtx) ([]handlerWrite, bool) {
	var out []handlerWrite
	lit := s.serverLiteral(e, c, 0)
	known := lit != nil
	keyed := false
	if lit != nil {
		for _, el := range lit.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Handler" {
					keyed = true
					out = append(out, handlerWrite{kv.Value, s.stateOfNode(c.fn, lit).cond})
				}
			}
		}
	}
	id, ok := unparen(e).(*ast.Ident)
	if ok && c.fn != nil {
		ast.Inspect(c.fn.decl.Body, func(n ast.Node) bool {
			as, ok := n.(*ast.AssignStmt)
			if !ok || len(as.Lhs) != len(as.Rhs) {
				return true
			}
			for i, l := range as.Lhs {
				sel, ok := l.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Handler" {
					continue
				}
				if x, ok := sel.X.(*ast.Ident); ok && s.sameVar(x, id, c) {
					out = append(out, handlerWrite{as.Rhs[i], s.stateOfNode(c.fn, as).cond})
				}
			}
			return true
		})
	}
	if lit != nil && !keyed {
		// Handler unset in the literal: unless some assignment is unconditional, a path
		// serves the default mux bare (a nil expr marks that serve)
		bare := true
		for _, h := range out {
			if !h.cond {
				bare = false
			}
		}
		if bare {
			out = append(out, handlerWrite{nil, false})
		}
	}
	return out, known
}

func (s *scan) sameVar(a, b *ast.Ident, c *fnCtx) bool {
	info := c.pkg.info
	oa, ob := info.Uses[a], info.Uses[b]
	if oa == nil {
		oa = info.Defs[a]
	}
	if ob == nil {
		ob = info.Defs[b]
	}
	if oa != nil || ob != nil {
		return oa == ob
	}
	return a.Name == b.Name
}
