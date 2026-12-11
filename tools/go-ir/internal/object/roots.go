package object

import (
	"go/token"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// The query value of a gorm chain holds only when nothing widened the chain before the calls we can see. The
// chain starts on a receiver; that receiver counts when its whole history is visible and plain:
//   - a package variable that is never assigned in the module except in its declaration (the package
//     initializer), or
//   - a parameter of a module function whose every call site passes a value that counts (a function whose
//     callers are not all visible, a method, a closure or a generic function never counts), through calls that
//     cannot add an OR (a fixed list of methods; Or, Not, Scopes, Clauses and any other call do not count).
//
// A root is plain only by an allowlist of uses: every use of the loaded variable or of the parameter is the
// receiver of a gorm chain call, or an argument to a module function whose parameter is plain by the same rule.
// A store, a field or element address, a Phi or copy, a conversion, a closure capture, a go or defer statement,
// a call to a function outside the module and any other use makes the root not plain, whatever it does.
//
// Anything else (a local, a Phi, a range or type-switch binding, an address-taken value, a struct field, a
// function result) is not a proven plain chain.

// isChainMethod: the gorm methods that keep a chain plain: they only add AND conditions, shape the statement or
// change nothing about the filter.
func isChainMethod(name string) bool {
	switch name {
	case "Model", "Table", "Select", "Omit", "Where", "Order", "Limit", "Offset", "WithContext", "Session", "Preload",
		"Unscoped", "Debug", "Distinct", "Group", "Having":
		return true
	}
	return false
}

// isFinisher: a method that ends a chain; it may follow the data-access call in the same expression.
func isFinisher(name string) bool {
	switch name {
	case "First", "Take", "Last", "Find", "FindInBatches", "FirstOrInit", "FirstOrCreate", "Delete", "Update", "Updates",
		"UpdateColumn", "UpdateColumns", "Save", "Create", "CreateInBatches", "Count", "Scan", "Pluck", "Row", "Rows", "Raw",
		"Exec", "ScanRows":
		return true
	}
	return false
}

// progIndex is what the roots check needs to know about the module: who calls each function, which functions
// are used as values, and every use of each package variable.
type progIndex struct {
	callers    map[*ssa.Function][]ssa.CallInstruction
	asValue    map[*ssa.Function]bool
	globalUses map[*ssa.Global][]ssa.Instruction
}

func (c *ctx) index() *progIndex {
	if c.idx != nil {
		return c.idx
	}
	ix := &progIndex{
		callers:    map[*ssa.Function][]ssa.CallInstruction{},
		asValue:    map[*ssa.Function]bool{},
		globalUses: map[*ssa.Global][]ssa.Instruction{},
	}
	seen := map[*ssa.Function]bool{}
	var scan func(fn *ssa.Function)
	scan = func(fn *ssa.Function) {
		if fn == nil || seen[fn] {
			return
		}
		seen[fn] = true
		for _, b := range fn.Blocks {
			for _, in := range b.Instrs {
				var callee ssa.Value
				if cc, ok := in.(ssa.CallInstruction); ok {
					common := cc.Common()
					if !common.IsInvoke() {
						callee = common.Value
						if sc := common.StaticCallee(); sc != nil {
							ix.callers[sc] = append(ix.callers[sc], cc)
						}
					}
				}
				var buf [8]*ssa.Value
				gseen := map[*ssa.Global]bool{}
				for _, op := range in.Operands(buf[:0]) {
					switch x := (*op).(type) {
					case *ssa.Function:
						if ssa.Value(x) != callee {
							ix.asValue[x] = true
						}
					case *ssa.Global:
						if !gseen[x] {
							gseen[x] = true
							ix.globalUses[x] = append(ix.globalUses[x], in)
						}
					}
				}
			}
		}
		for _, a := range fn.AnonFuncs {
			scan(a)
		}
	}
	for _, fn := range c.r.Funcs {
		scan(fn)
	}
	c.idx = ix
	return ix
}

// plainRoot reports whether v, the receiver of a gorm chain (or a value passed to a parameter that is), is a
// handle whose history is visible and cannot hold an OR.
func (c *ctx) plainRoot(v ssa.Value, depth int, seen map[*ssa.Parameter]bool) bool {
	if v == nil || depth > 12 || c.partial() {
		return false
	}
	switch x := v.(type) {
	case *ssa.UnOp:
		if g, ok := x.X.(*ssa.Global); ok && x.Op == token.MUL {
			return c.globalPlain(g, depth+1, seen)
		}
	case *ssa.Parameter:
		return c.paramPlain(x, depth+1, seen)
	case *ssa.Call:
		cc := x.Common()
		n := c.calleeOf(cc)
		if cc.IsInvoke() || !n.ok || !n.hasRecv || n.recv != "DB" || !strings.Contains(n.pkg, "gorm") || !isChainMethod(n.name) {
			return false
		}
		uses := 0
		for _, r := range *x.Referrers() {
			if _, dbg := r.(*ssa.DebugRef); !dbg {
				uses++
			}
		}
		if uses != 1 { // a statement used twice can be widened through the other use
			return false
		}
		rv, ok := operand(cc, 0)
		return ok && c.plainRoot(rv, depth+1, seen)
	}
	return false
}

// globalPlain: a package variable of the module whose only store is in the package initializer, with a value
// that is itself plain, and whose address is never taken.
func (c *ctx) globalPlain(g *ssa.Global, depth int, seen map[*ssa.Parameter]bool) bool {
	if g.Pkg == nil || !c.modPkgs[g.Pkg.Pkg] {
		return false
	}
	for _, in := range c.index().globalUses[g] {
		switch x := in.(type) {
		case *ssa.UnOp:
			if x.Op != token.MUL || x.X != ssa.Value(g) || !c.usesPlain(x, depth+1, seen) {
				return false
			}
		case *ssa.Store:
			if x.Addr != ssa.Value(g) || in.Parent() == nil || in.Parent().Synthetic != "package initializer" || !c.initPlain(x.Val, depth+1, seen) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// initPlain: the value a package initializer stores: nil, a handle opened by the gorm package, or a plain
// chain.
func (c *ctx) initPlain(v ssa.Value, depth int, seen map[*ssa.Parameter]bool) bool {
	if depth > 12 {
		return false
	}
	if k, ok := v.(*ssa.Const); ok && k.IsNil() {
		return true
	}
	if e, ok := v.(*ssa.Extract); ok {
		v = e.Tuple
	}
	if call, ok := v.(*ssa.Call); ok {
		cc := call.Common()
		if n := c.calleeOf(cc); !cc.IsInvoke() && n.ok && !n.hasRecv && strings.Contains(n.pkg, "gorm") && !c.modPkgs[n.tpkg] {
			return true
		}
	}
	return c.plainRoot(v, depth, seen)
}

// paramPlain: a parameter of a plain module function, never reassigned (an assigned or address-taken parameter
// is not the Parameter value itself in SSA), that no one in the module can call except through the call sites
// seen, each of which passes a plain value.
func (c *ctx) paramPlain(p *ssa.Parameter, depth int, seen map[*ssa.Parameter]bool) bool {
	fn := p.Parent()
	if fn == nil || fn.Parent() != nil || fn.Synthetic != "" || fn.Signature.Recv() != nil || fn.Origin() != nil || fn.TypeParams().Len() > 0 {
		return false
	}
	if seen[p] {
		return true // a cycle of calls: the other call sites decide
	}
	seen[p] = true
	if !c.usesPlain(p, depth+1, seen) {
		return false
	}
	ix := c.index()
	callers := ix.callers[fn]
	if ix.asValue[fn] || len(callers) == 0 {
		return false
	}
	idx := -1
	for i, q := range fn.Params {
		if q == p {
			idx = i
		}
	}
	if idx < 0 {
		return false
	}
	for _, k := range callers {
		av, ok := argAt(k, fn, idx)
		if !ok || !c.plainRoot(av, depth+1, seen) {
			return false
		}
	}
	return true
}

// plainChain reports whether the gorm data-access call's receiver chain is proven plain: its root is a plain
// root, and every call chained with it is a method that cannot add an OR.
func (fc *flowCtx) plainChain() bool {
	rv := receiver(fc.sink)
	if rv == nil || !fc.c.plainRoot(rv, 0, map[*ssa.Parameter]bool{}) {
		return false
	}
	for _, call := range fc.fluent {
		n := fc.c.calleeOf(call.Common())
		if n.ok && strings.Contains(n.pkg, "gorm") && n.hasRecv && !isChainMethod(n.name) && !isFinisher(n.name) {
			return false
		}
	}
	return true
}

// partial: some function of the module has no analysed body (a package that failed to type-check, a limited
// function), or a package has Go files its build constraints leave out (a widening write may sit in one), so a write that widens a root may be invisible: no root counts as plain.
func (c *ctx) partial() bool {
	if c.r.HasIgnoredFiles() || len(c.r.Limited) > 0 || (c.tr != nil && len(c.tr.Limited) > 0) {
		return true
	}
	for _, n := range c.r.Notes {
		if strings.HasPrefix(n, "taint limited to single functions") {
			return true
		}
	}
	return false
}

// rootMethod: the gorm methods a plain root may be the receiver of. Or, Not and the like build a new statement
// from the root and do not change it; Use and Callback (which register code that runs on every query) are not
// listed.
func rootMethod(name string) bool {
	if isChainMethod(name) || isFinisher(name) {
		return true
	}
	switch name {
	case "Or", "Not", "Joins", "InnerJoins", "Scopes", "Clauses", "Begin", "Transaction", "AutoMigrate":
		return true
	}
	return false
}

// usesPlain: every use of the root value v (a loaded package variable or a parameter) is on the allowlist: the
// receiver of a gorm method (and not also another argument of it), or an argument to a function of the module
// whose parameter is plain. Debug references do not count. Any other referrer (Store, FieldAddr, IndexAddr, Phi,
// conversion, MakeInterface, MakeClosure, go, defer, an interface call, a function outside the module) is not
// allowed.
func (c *ctx) usesPlain(v ssa.Value, depth int, seen map[*ssa.Parameter]bool) bool {
	if depth > 12 {
		return false
	}
	refs := v.Referrers()
	if refs == nil {
		return true
	}
	for _, r := range *refs {
		switch x := r.(type) {
		case *ssa.DebugRef:
		case *ssa.Call:
			cc := x.Common()
			if cc.IsInvoke() || cc.Value == v {
				return false
			}
			if n := c.calleeOf(cc); n.ok && n.hasRecv && n.recv == "DB" && strings.Contains(n.pkg, "gorm") && !c.modPkgs[n.tpkg] {
				if !rootMethod(n.name) || len(cc.Args) == 0 || cc.Args[0] != v {
					return false
				}
				for _, a := range cc.Args[1:] {
					if a == v {
						return false
					}
				}
				continue
			}
			fn := cc.StaticCallee()
			if fn == nil || fn.Pkg == nil || !c.modPkgs[fn.Pkg.Pkg] || len(fn.Blocks) == 0 || len(fn.Params) != len(cc.Args) {
				return false
			}
			for i, a := range cc.Args {
				if a == v && !c.paramPlain(fn.Params[i], depth+1, seen) {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}
