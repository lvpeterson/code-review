package routes

import (
	"go/ast"
	"go/token"
	"sort"
)

// link ties function parameters to their call sites: a parameter router whose
// every call site passes the same known router becomes a child of it; any
// unknown call site (function value, no caller, unresolved argument, two
// different routers) leaves it incomplete.
func (s *scan) link() {
	for _, ref := range s.fnRefs {
		if ref.call != nil {
			if r := s.fnArgRouter(ref.call, ref.c); r != nil {
				s.callSites[ref.fn] = append(s.callSites[ref.fn], &site{call: ref.call, c: ref.c, router: r})
				s.fnArgCalls[ref.call] = append(s.fnArgCalls[ref.call], ref.fn)
				if ref.c.fn != nil {
					s.callees[ref.c.fn] = append(s.callees[ref.c.fn], ref.fn)
				}
				continue
			}
		}
		s.escaped[ref.fn] = true
	}
	for _, fn := range s.funcs {
		if fn.recv != "" && s.ifaceUsed[fn.name] {
			s.escaped[fn] = true // may be called through an interface
		}
	}
	done := map[*router]bool{}
	for changed := true; changed; {
		changed = false
		for _, r := range append([]*router{}, s.routers...) {
			if !r.pending || done[r] {
				continue
			}
			done[r], changed = true, true
			s.linkParam(r)
		}
	}
}

// fnArgRouter is the sub-router handed to a function value passed to a chi or
// fiber Route/Group call.
func (s *scan) fnArgRouter(call *ast.CallExpr, c *fnCtx) *router {
	sel, ok := unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	base := s.routerOf(sel.X, c)
	if base == nil {
		return nil
	}
	g, ok := s.t.Frameworks[base.fw].GroupMethods[sel.Sel.Name]
	if !ok || (g.Kind != "inline_group" && g.Kind != "subrouter_fn") {
		return nil
	}
	for _, a := range call.Args {
		if _, isLit := a.(*ast.FuncLit); isLit {
			return nil
		}
	}
	return s.callRouterN(call, c, 0)
}

func (s *scan) linkParam(r *router) {
	r.pending = false
	fn := r.paramOf
	sites := s.callSites[fn]
	if s.lossy || s.escaped[fn] || len(sites) == 0 {
		r.own = false
		return
	}
	var parent *router
	for _, st := range sites {
		var pr *router
		switch {
		case st.router != nil:
			if r.paramIdx == 0 {
				pr = st.router
			}
		case r.paramIdx < len(st.args) && !(st.call.Ellipsis.IsValid() && r.paramIdx >= len(st.args)-1):
			pr = s.routerOf(st.args[r.paramIdx], st.c)
		}
		if pr == nil {
			r.own = false
			return
		}
		if pr == r {
			continue
		}
		if parent != nil && parent != pr {
			r.own = false
			return
		}
		parent = pr
	}
	if parent == nil || r.parent != nil {
		r.own = false
		return
	}
	r.parent, r.own = parent, true
	r.withMW = append([]mwRef{}, parent.withMW...)
}

const seqStepLimit = 400000

// startsOf are the functions a router tree's walk begins with: the creating
// function, or for a router built by a package variable initialiser the
// package's init functions and main, in that order.
func (s *scan) startsOf(root *router) []*funcInfo {
	if root.scope != nil {
		return []*funcInfo{root.scope}
	}
	if root.initPkg == nil {
		return nil
	}
	var inits []*funcInfo
	var main *funcInfo
	for _, fn := range s.funcs {
		if fn.pkg != root.initPkg || fn.recv != "" {
			continue
		}
		switch fn.name {
		case "init":
			inits = append(inits, fn)
		case "main":
			main = fn
		}
	}
	if main != nil {
		inits = append(inits, main)
	}
	return inits
}

// assignSeq numbers registrations per router tree by a depth-first walk from
// the root router's creating function, following calls into functions that
// register on the tree. A registration reached by more than one path, inside a
// loop, a deferred call, a goroutine or a function literal gets no seq; the
// conditions on the path are merged into conditional.
func (s *scan) assignSeq() {
	byRoot := map[*router][]*event{}
	var all []*event
	routersAt := map[token.Pos][]*router{}
	for _, r := range s.routers {
		routersAt[r.pos] = append(routersAt[r.pos], r)
	}
	for _, evs := range s.events {
		all = append(all, evs...)
	}
	for _, ev := range all {
		byRoot[ev.ro.root] = append(byRoot[ev.ro.root], ev)
	}
	// reverse call graph: callee -> callers
	callers := map[*funcInfo][]*funcInfo{}
	for caller, cs := range s.callees {
		for _, callee := range cs {
			callers[callee] = append(callers[callee], caller)
		}
	}
	var roots []*router
	for r := range byRoot {
		roots = append(roots, r)
	}
	sort.Slice(roots, func(i, j int) bool { return roots[i].order < roots[j].order })
	for _, root := range roots {
		starts := s.startsOf(root)
		if len(starts) == 0 {
			continue
		}
		reach := map[*funcInfo]bool{}
		var queue []*funcInfo
		for _, ev := range byRoot[root] {
			if ev.fn != nil && !reach[ev.fn] {
				reach[ev.fn] = true
				queue = append(queue, ev.fn)
			}
		}
		for len(queue) > 0 {
			f := queue[0]
			queue = queue[1:]
			for _, caller := range callers[f] {
				if !reach[caller] {
					reach[caller] = true
					queue = append(queue, caller)
				}
			}
		}
		counter := 0
		onStack := map[*funcInfo]bool{}
		var dfs func(fn *funcInfo, st wstate)
		dfs = func(fn *funcInfo, st wstate) {
			if onStack[fn] || s.seqSteps > seqStepLimit {
				return
			}
			onStack[fn] = true
			defer delete(onStack, fn)
			c := s.ctxOf(fn)
			s.walk(fn.decl.Body, st, func(call *ast.CallExpr, cur wstate) {
				s.seqSteps++
				for _, r := range routersAt[call.Pos()] {
					if r.root != root {
						continue
					}
					r.cVisits++
					r.cNull = r.cNull || cur.nullSeq()
					r.cSeq = counter
					counter++
				}
				for _, ev := range s.events[call] {
					if ev.ro.root != root {
						continue
					}
					ev.visits++
					ev.condPath = ev.condPath || cur.cond
					ev.nullSeq = ev.nullSeq || cur.nullSeq()
					if ev.route != nil || ev.use != nil {
						ev.seq = counter
						counter++
					}
				}
				if callee := s.calleeOf(call, c); callee != nil && reach[callee] {
					dfs(callee, cur)
				}
				for _, callee := range s.fnArgCalls[call] {
					if reach[callee] {
						dfs(callee, cur)
					}
				}
			})
		}
		for _, start := range starts {
			dfs(start, wstate{})
		}
	}
	for _, r := range s.routers {
		// a constructor-built router in another function than its tree's root (a returned
		// router) is not ordered
		sameFn := !r.ctor || r.root == nil || r.scope == r.root.scope
		if r.cVisits == 1 && !r.cNull && sameFn {
			v := r.cSeq
			r.seq = &v
		}
	}
	for _, ev := range all {
		cond := ev.local || ev.condPath
		var seq *int
		if ev.visits == 1 && !ev.nullSeq {
			v := ev.seq
			seq = &v
		}
		switch {
		case ev.route != nil:
			ev.route.seq = seq
		case ev.use != nil:
			ev.use.seq = seq
			ev.use.cond = ev.use.cond || cond
		case ev.wrap != nil:
			ev.wrap.cond = ev.wrap.cond || cond
		}
	}
}
