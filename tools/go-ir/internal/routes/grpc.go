package routes

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"regexp"
	"sort"
	"strings"
)

var (
	registerRE = regexp.MustCompile(`^Register(\w+)Server$`)
	descRE     = regexp.MustCompile(`^(\w+)_ServiceDesc$`)
)

type grpcCover struct {
	kinds   map[string]bool
	need    map[string]bool
	wrapper *wrapRec
}

type rpcKind struct {
	ro   *router
	kind string
}

// descInfo is what a generated or hand written grpc.ServiceDesc says.
type descInfo struct {
	service string
	unary   []string
	streams []string
}

// grpcOptions turns the interceptor options of grpc.NewServer into one root
// wrapper. An option that is not a recognisable grpc.X(...) call, or a
// spread argument, leaves the server incomplete.
func (s *scan) grpcOptions(call *ast.CallExpr, ro *router, c *fnCtx) {
	opts := s.t.Frameworks["grpc"].InterceptorOptions
	var refs []mwRef
	kinds := map[string]bool{}
	complete := true
	for _, a := range call.Args {
		oc, ok := unparen(a).(*ast.CallExpr)
		var sel *ast.SelectorExpr
		if ok {
			sel, _ = unparen(oc.Fun).(*ast.SelectorExpr)
		}
		if sel == nil || frameworkFor(s.t, s.pkgPathOf(sel.X, c)) != "grpc" {
			complete = false
			continue
		}
		kind, isInterceptor := opts[sel.Sel.Name]
		if !isInterceptor {
			continue
		}
		kinds[kind] = true
		for i, ia := range oc.Args {
			if oc.Ellipsis.IsValid() && i == len(oc.Args)-1 {
				complete = false
				continue
			}
			refs = append(refs, s.mwRef(ia, c, ro.resolution, ro.fw))
		}
	}
	if call.Ellipsis.IsValid() {
		complete = false
	}
	ro.own = complete
	if len(refs) == 0 {
		return
	}
	st := wstate{}
	if c.fn != nil {
		st = s.stateAt(c.fn, call)
	}
	rec := s.addWrapper(call, ro, refs, c, st)
	s.cover[ro] = &grpcCover{kinds: kinds, need: map[string]bool{}, wrapper: rec}
}

// stateAt is the walk state at a call inside fn.
func (s *scan) stateAt(fn *funcInfo, target *ast.CallExpr) wstate {
	var out wstate
	s.walk(fn.decl.Body, wstate{}, func(call *ast.CallExpr, st wstate) {
		if call == target {
			out = st
		}
	})
	return out
}

func (s *scan) onPackageCall(call *ast.CallExpr, op ast.Expr, path, name string, args []ast.Expr, c *fnCtx, st wstate) bool {
	file, line := s.loc(call.Pos())
	if name == "Register" && strings.HasSuffix(path, "/reflection") && frameworkFor(s.t, path) == "grpc" {
		s.note("grpc reflection registered at %s:%d", file, line)
		return true
	}
	m := registerRE.FindStringSubmatch(name)
	if m == nil || len(args) < 2 {
		return false
	}
	srv := s.routerOf(args[0], c)
	if srv == nil {
		s.note("possible grpc service registration on unresolved server at %s:%d", file, line)
	} else if srv.fw == "grpc" {
		alias := s.bare(op)
		d := s.descByName(path, m[1]+"_ServiceDesc", c)
		service := alias + "." + m[1]
		if d != nil {
			service = d.service
		}
		s.grpcService(call, srv, m[1], service, d, args[1], c, st)
	}
	return true
}

// registerService handles s.RegisterService(&desc, impl).
func (s *scan) registerService(n *ast.CallExpr, args []ast.Expr, ro *router, c *fnCtx, st wstate) {
	file, line := s.loc(n.Pos())
	if len(args) < 2 {
		s.note("%s:%d: grpc RegisterService descriptor not resolved", file, line)
		return
	}
	d := s.descOf(args[0], c)
	svc := ""
	service := ""
	if d != nil {
		service = d.service
		svc = d.service
		if i := strings.LastIndex(svc, "."); i >= 0 {
			svc = svc[i+1:]
		}
	} else if x, ok := unparen(args[0]).(*ast.UnaryExpr); ok && x.Op == token.AND {
		if sel, ok := unparen(x.X).(*ast.SelectorExpr); ok {
			if m := descRE.FindStringSubmatch(sel.Sel.Name); m != nil {
				svc = m[1]
				service = s.bare(sel.X) + "." + m[1]
			}
		}
	}
	if service == "" {
		s.note("%s:%d: grpc RegisterService descriptor not resolved", file, line)
		return
	}
	s.grpcService(n, ro, svc, service, d, args[1], c, st)
}

// descByName finds the ServiceDesc variable name in the package at path.
func (s *scan) descByName(path, name string, c *fnCtx) *descInfo {
	pi := s.pkgByPath[path]
	if pi == nil || pi.pvars == nil {
		return nil
	}
	rhs, ok := pi.pvars[name]
	if !ok {
		return nil
	}
	return s.descLiteral(rhs, &fnCtx{pkg: pi, file: s.fileOfPos(rhs.Pos())})
}

// descOf resolves the first argument of RegisterService (`&pb.X_ServiceDesc`,
// `&desc`) to its composite literal.
func (s *scan) descOf(arg ast.Expr, c *fnCtx) *descInfo {
	e := unparen(arg)
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = unparen(u.X)
	}
	switch x := e.(type) {
	case *ast.SelectorExpr:
		if path := s.pkgPathOf(x.X, c); path != "" {
			return s.descByName(path, x.Sel.Name, c)
		}
	case *ast.Ident:
		local := false
		if v, ok := c.pkg.info.Uses[x].(*types.Var); ok && !isPkgLevel(v) {
			local = true
		}
		if rhs, ok := c.pkg.pvars[x.Name]; ok && !local {
			return s.descLiteral(rhs, &fnCtx{pkg: c.pkg, file: s.fileOfPos(rhs.Pos())})
		}
		if rhs := s.singleAssign(x, c); rhs != nil {
			return s.descLiteral(rhs, c)
		}
	case *ast.CompositeLit:
		return s.descLiteral(x, c)
	}
	return nil
}

func (s *scan) descLiteral(e ast.Expr, c *fnCtx) *descInfo {
	e = unparen(e)
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = unparen(u.X)
	}
	lit, ok := e.(*ast.CompositeLit)
	if !ok || c.file == nil {
		return nil
	}
	d := &descInfo{}
	got := false
	for _, el := range lit.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		switch key.Name {
		case "ServiceName":
			if v, ok := s.constString(kv.Value, c); ok {
				d.service, got = v, true
			}
		case "Methods":
			d.unary = s.descNames(kv.Value, "MethodName", c)
		case "Streams":
			d.streams = s.descNames(kv.Value, "StreamName", c)
		}
	}
	if !got {
		return nil
	}
	return d
}

func (s *scan) descNames(e ast.Expr, field string, c *fnCtx) []string {
	lit, ok := unparen(e).(*ast.CompositeLit)
	if !ok {
		return nil
	}
	var out []string
	for _, el := range lit.Elts {
		item, ok := el.(*ast.CompositeLit)
		if !ok {
			continue
		}
		for _, f := range item.Elts {
			if kv, ok := f.(*ast.KeyValueExpr); ok {
				if k, ok := kv.Key.(*ast.Ident); ok && k.Name == field {
					if v, ok := s.constString(kv.Value, c); ok {
						out = append(out, v)
					}
				}
			}
		}
	}
	return out
}

// implTypes are the concrete named types a registered implementation
// expression can have; an interface-typed parameter is followed to the
// arguments of its call sites.
func (s *scan) implTypes(e ast.Expr, c *fnCtx, depth int) []*types.Named {
	if depth > 4 {
		return nil
	}
	if t := c.pkg.info.TypeOf(e); validType(t) {
		t = types.Unalias(t)
		if p, ok := t.(*types.Pointer); ok {
			t = types.Unalias(p.Elem())
		}
		if n, ok := t.(*types.Named); ok && !types.IsInterface(n) {
			return []*types.Named{n}
		}
	}
	switch x := unparen(e).(type) {
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			return s.implTypes(x.X, c, depth+1)
		}
	case *ast.Ident:
		obj := c.pkg.info.Uses[x]
		_, defs := s.lookupVar(x, obj, c)
		var out []*types.Named
		for _, d := range defs {
			switch d.kind {
			case vAssign:
				if d.tuple < 0 {
					out = append(out, s.implTypes(d.rhs, c, depth+1)...)
				}
			case vParam:
				if fd, ok := d.owner.(*ast.FuncDecl); ok {
					for _, st := range s.callSites[s.fnByDecl[fd]] {
						if d.idx < len(st.args) && st.router == nil {
							out = append(out, s.implTypes(st.args[d.idx], st.c, depth+1)...)
						}
					}
				}
			}
		}
		return uniqNamed(out)
	}
	return nil
}

func uniqNamed(in []*types.Named) []*types.Named {
	var out []*types.Named
	for _, n := range in {
		dup := false
		for _, o := range out {
			dup = dup || o == n
		}
		if !dup {
			out = append(out, n)
		}
	}
	return out
}

// rpcKindOf classifies a service method from its signature.
func rpcKindOf(sig *types.Signature) string {
	if sig == nil {
		return "unknown"
	}
	params, results := sig.Params(), sig.Results()
	for i := 0; i < params.Len(); i++ {
		if isServerStream(params.At(i).Type()) {
			return "stream"
		}
	}
	if params.Len() == 2 && isNamed(params.At(0).Type(), "context", "Context") &&
		results.Len() == 2 && isNamed(results.At(1).Type(), "", "error") {
		return "unary"
	}
	return "unknown"
}

func isNamed(t types.Type, pkg, name string) bool {
	t = types.Unalias(t)
	if pkg == "" {
		b, ok := t.(*types.Named)
		return ok && b.Obj().Pkg() == nil && b.Obj().Name() == name
	}
	n, ok := t.(*types.Named)
	return ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == pkg && n.Obj().Name() == name
}

// isServerStream reports whether a parameter type implements grpc.ServerStream
// (a SendMsg and RecvMsg method pair, or the grpc type itself).
func isServerStream(t types.Type) bool {
	if !validType(t) {
		return false
	}
	t = types.Unalias(t)
	if n, ok := t.(*types.Named); ok && n.Obj().Name() == "ServerStream" &&
		n.Obj().Pkg() != nil && frameworkForPath(n.Obj().Pkg().Path()) {
		return true
	}
	ms := types.NewMethodSet(t)
	if _, isPtr := t.(*types.Pointer); !isPtr && !types.IsInterface(t) {
		ms = types.NewMethodSet(types.NewPointer(t))
	}
	send, recv := false, false
	for i := 0; i < ms.Len(); i++ {
		switch ms.At(i).Obj().Name() {
		case "SendMsg":
			send = true
		case "RecvMsg":
			recv = true
		}
	}
	return send && recv
}

func frameworkForPath(path string) bool {
	return path == "google.golang.org/grpc" || strings.HasPrefix(path, "google.golang.org/grpc/")
}

type rpcMethod struct {
	name string
	fn   *funcInfo
	kind string
}

// grpcService emits one route per RPC of a registered service.
func (s *scan) grpcService(n *ast.CallExpr, ro *router, svc, service string, d *descInfo, impl ast.Expr, c *fnCtx, st wstate) {
	file, line := s.loc(n.Pos())
	nts := s.implTypes(impl, c, 0)
	if len(nts) != 1 {
		s.note("%s:%d: grpc service %s implementation type not resolved", file, line, svc)
		return
	}
	named := nts[0]
	ms := types.NewMethodSet(types.NewPointer(named))
	byName := map[string]rpcMethod{}
	for i := 0; i < ms.Len(); i++ {
		f, ok := ms.At(i).Obj().(*types.Func)
		if !ok || !f.Exported() {
			continue
		}
		sig, _ := f.Type().(*types.Signature)
		byName[f.Name()] = rpcMethod{name: f.Name(), fn: s.fnByObj[f.Origin()], kind: rpcKindOf(sig)}
	}
	var methods []rpcMethod
	if d != nil && len(d.unary)+len(d.streams) > 0 {
		add := func(names []string, fallback string) {
			for _, nm := range names {
				m, ok := byName[nm]
				if !ok {
					m = rpcMethod{name: nm, kind: fallback}
				} else if m.kind == "unknown" && m.fn == nil {
					// not declared here: the descriptor says which list the RPC is in
					m.kind = fallback
				}
				methods = append(methods, m)
			}
		}
		add(d.unary, "unary")
		add(d.streams, "stream")
	} else {
		for _, m := range byName {
			if m.fn != nil {
				methods = append(methods, m)
			}
		}
		sort.Slice(methods, func(i, j int) bool {
			a, b := methods[i].fn, methods[j].fn
			if a.file.rel != b.file.rel {
				return a.file.rel < b.file.rel
			}
			return a.decl.Pos() < b.decl.Pos()
		})
	}
	if len(methods) == 0 {
		s.note("%s:%d: grpc service %s has no methods on %s", file, line, svc, named.Obj().Name())
		return
	}
	for _, m := range methods {
		s.rpcKinds = append(s.rpcKinds, rpcKind{ro, m.kind})
		var hnode ast.Node
		if m.fn != nil {
			hnode = m.fn.decl
		}
		s.emit(n, ro, nil, fmt.Sprintf("/%s/%s", service, m.name), m.fn, m.name, nil, hnode, c, st)
	}
}

// finishGrpc: interceptors only run for the RPC kinds they were registered
// for, and an RPC of unknown kind is never covered.
func (s *scan) finishGrpc() {
	for _, rk := range s.rpcKinds {
		steps := 0
		for cur := rk.ro; cur != nil && steps < 64; cur, steps = cur.parent, steps+1 {
			if cov := s.cover[cur]; cov != nil {
				cov.need[rk.kind] = true
			}
		}
	}
	var covers []*grpcCover
	for _, cov := range s.cover {
		covers = append(covers, cov)
	}
	sort.Slice(covers, func(i, j int) bool { return covers[i].wrapper.ord < covers[j].wrapper.ord })
	for _, cov := range covers {
		uncovered := false
		for k := range cov.need {
			uncovered = uncovered || !cov.kinds[k]
		}
		if !uncovered {
			continue
		}
		cov.wrapper.cond = true
		var ks []string
		for k := range cov.kinds {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		s.note("gRPC interceptors cover only %s RPCs; %s:%d", strings.Join(ks, "/"), cov.wrapper.f.File, cov.wrapper.f.Line)
	}
}
