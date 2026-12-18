package taint

import (
	"go/token"
	"regexp/syntax"

	"golang.org/x/tools/go/ssa"
)

// Guards. A guard cleans a value only inside the blocks that the success edge of its check dominates, and only
// the SSA value that was checked: a changed value is a new SSA value and is not covered. A block counts as
// the target of a guard only when every edge into it is a success edge of a check of that value.

// atom says: on the edge of the If where the condition equals edge, the checked value v is clean for mask.
type atom struct {
	v    ssa.Value
	mask ClassSet
	edge bool
	dyn  func(*fa) bool // an extra condition that must hold when the guard is used
}

type guardEntry struct {
	blk  *ssa.BasicBlock
	mask ClassSet
	dyn  []func(*fa) bool
}

type pending struct {
	ifb  *ssa.BasicBlock
	mask ClassSet
	dyn  func(*fa) bool
}

func (a *fa) buildGuards() {
	a.guards = map[ssa.Value][]guardEntry{}
	cand := map[ssa.Value]map[*ssa.BasicBlock][]pending{}
	for _, b := range a.fn.Blocks {
		if len(b.Instrs) == 0 || len(b.Succs) != 2 {
			continue
		}
		ifi, ok := b.Instrs[len(b.Instrs)-1].(*ssa.If)
		if !ok || b.Succs[0] == b.Succs[1] {
			continue
		}
		ats := a.condAtoms(ifi.Cond)
		if len(ats) > 0 {
			if a.ifAtoms == nil {
				a.ifAtoms = map[*ssa.BasicBlock][]atom{}
			}
			a.ifAtoms[b] = ats
		}
		for _, at := range ats {
			s := b.Succs[1]
			if at.edge {
				s = b.Succs[0]
			}
			m := cand[at.v]
			if m == nil {
				m = map[*ssa.BasicBlock][]pending{}
				cand[at.v] = m
			}
			m[s] = append(m[s], pending{b, at.mask, at.dyn})
		}
	}
	for v, bm := range cand {
		for s, ps := range bm {
			if len(s.Preds) == 0 {
				continue
			}
			mask := ^ClassSet(0)
			var dyns []func(*fa) bool
			ok := true
			for _, pr := range s.Preds {
				var pm ClassSet
				found := false
				for _, p := range ps {
					if p.ifb == pr {
						pm |= p.mask
						found = true
						if p.dyn != nil {
							dyns = append(dyns, p.dyn)
						}
					}
				}
				if !found {
					ok = false
					break
				}
				mask &= pm
			}
			if ok && mask != 0 {
				a.guards[v] = append(a.guards[v], guardEntry{blk: s, mask: mask, dyn: dyns})
			}
		}
	}
	a.buildBoundKeys()
}

// guardMask returns the classes the value is known clean for where it is used in blk.
func (a *fa) guardMask(v ssa.Value, blk *ssa.BasicBlock) ClassSet {
	es := a.guards[v]
	if len(es) == 0 || blk == nil {
		return 0
	}
	var mask ClassSet
	for _, e := range es {
		if !e.blk.Dominates(blk) {
			continue
		}
		valid := true
		for _, d := range e.dyn {
			valid = valid && d(a)
		}
		if valid {
			mask |= e.mask
		}
	}
	if mask&pseudoAll == pseudoAll {
		mask |= bitRedirect
	}
	return mask & (allClasses | paramBoundAll)
}

// condAtoms recognises the checks that clean a value.
func (a *fa) condAtoms(cond ssa.Value) []atom {
	switch c := cond.(type) {
	case *ssa.UnOp:
		if c.Op == token.NOT {
			inner := a.condAtoms(c.X)
			for i := range inner {
				inner[i].edge = !inner[i].edge
			}
			return inner
		}
	case *ssa.BinOp:
		if c.Op == token.EQL || c.Op == token.NEQ {
			return a.eqAtoms(c)
		}
		if c.Op == token.LSS || c.Op == token.LEQ || c.Op == token.GTR || c.Op == token.GEQ {
			return a.boundAtoms(c)
		}
	case *ssa.Extract:
		switch t := c.Tuple.(type) {
		case *ssa.Lookup:
			if c.Index == 1 && t.CommaOk {
				return a.memberAtoms(t)
			}
		case *ssa.Call:
			if c.Index == 0 {
				return a.callAtoms(t)
			}
		}
	case *ssa.Call:
		return a.callAtoms(c)
	}
	return nil
}

// withUnwrapped lists v and the values it was converted from by conversions that keep the data.
func withUnwrapped(v ssa.Value) []ssa.Value {
	out := []ssa.Value{v}
	for {
		switch x := v.(type) {
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		default:
			return out
		}
		out = append(out, v)
	}
}

func (a *fa) eqAtoms(c *ssa.BinOp) []atom {
	var v ssa.Value
	switch {
	case isNonNilConst(c.Y) && !isNonNilConst(c.X):
		v = c.X
	case isNonNilConst(c.X) && !isNonNilConst(c.Y):
		v = c.Y
	default:
		return nil
	}
	edge := c.Op == token.EQL
	var out []atom
	for _, u := range withUnwrapped(v) {
		out = append(out, atom{v: u, mask: numericClean, edge: edge})
	}
	for _, root := range a.hostRoots(v) {
		out = append(out, atom{v: root, mask: bitRedirect, edge: edge})
	}
	return out
}

// hostRoots finds the URL and the string it was parsed from when v is the host of a parsed URL.
func (a *fa) hostRoots(v ssa.Value) []ssa.Value {
	var u ssa.Value
	switch x := v.(type) {
	case *ssa.UnOp:
		if fld, ok := x.X.(*ssa.FieldAddr); ok && x.Op == token.MUL {
			if n := namedOf(fld.X.Type()); n != nil && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "net/url" &&
				n.Obj().Name() == "URL" && fieldName(fld.X.Type(), fld.Field) == "Host" {
				u = fld.X
			}
		}
	case *ssa.Call:
		if sc := x.Call.StaticCallee(); sc != nil && len(x.Call.Args) == 1 {
			if id := a.w.identify(sc); id.ok && id.pkg == "net/url" && id.recv == "URL" && (id.name == "Hostname" || id.name == "Host") {
				u = x.Call.Args[0]
			}
		}
	}
	if u == nil {
		return nil
	}
	roots := []ssa.Value{u}
	if ex, ok := u.(*ssa.Extract); ok && ex.Index == 0 {
		if call, ok := ex.Tuple.(*ssa.Call); ok {
			if sc := call.Call.StaticCallee(); sc != nil && len(call.Call.Args) >= 1 {
				if id := a.w.identify(sc); id.ok && id.pkg == "net/url" && id.recv == "" && (id.name == "Parse" || id.name == "ParseRequestURI") {
					roots = append(roots, withUnwrapped(call.Call.Args[0])...)
				}
			}
		}
	}
	return roots
}

// memberAtoms: `_, ok := m[v]; ok` cleans v when no key of m can be tainted.
func (a *fa) memberAtoms(t *ssa.Lookup) []atom {
	m := t.X
	dyn := func(a *fa) bool { return !a.keysTainted(m) }
	var out []atom
	for _, u := range withUnwrapped(t.Index) {
		out = append(out, atom{v: u, mask: numericClean, edge: true, dyn: dyn})
	}
	return out
}

func (a *fa) keysTainted(m ssa.Value) bool {
	f := a.base(m)
	tainted := false
	a.expand(f).each(func(p string, l *Label) {
		if p == "" || pathUnder(p, "[k]") {
			tainted = true
		}
	})
	return tainted
}

// callAtoms: filepath.IsLocal, regexp matches with an anchored constant pattern, and strings.HasPrefix tests.
func (a *fa) callAtoms(c *ssa.Call) []atom {
	sc := c.Call.StaticCallee()
	if sc == nil {
		return nil
	}
	id := a.w.identify(sc)
	if !id.ok {
		return nil
	}
	args := c.Call.Args
	var out []atom
	add := func(v ssa.Value, mask ClassSet, edge bool) {
		for _, u := range withUnwrapped(v) {
			out = append(out, atom{v: u, mask: mask, edge: edge})
		}
	}
	switch {
	case id.pkg == "path/filepath" && id.recv == "" && id.name == "IsLocal" && len(args) == 1:
		add(args[0], bitPath, true)
	case id.pkg == "regexp" && id.recv == "" && id.name == "MatchString" && len(args) == 2:
		if pat, ok := constString(args[0]); ok && a.w.anchoredBoth(pat) {
			add(args[1], numericClean&^bitPath, true)
		}
	case id.pkg == "regexp" && id.recv == "Regexp" && id.name == "MatchString" && len(args) == 2:
		if pat, ok := a.regexpPattern(args[0]); ok && a.w.anchoredBoth(pat) {
			add(args[1], numericClean&^bitPath, true)
		}
	case id.pkg == "strings" && id.recv == "" && id.name == "HasPrefix" && len(args) == 2:
		if p, ok := constString(args[1]); ok {
			switch p {
			case "/":
				add(args[0], pseudoSlash, true)
			case "//":
				add(args[0], pseudoNoDouble, false)
			case `/\`:
				add(args[0], pseudoNoBackslsh, false)
			}
		}
	}
	return out
}

// regexpPattern finds the constant pattern of a compiled expression: a direct regexp.MustCompile or Compile
// call, or a package-level variable assigned exactly once from one.
func (a *fa) regexpPattern(re ssa.Value) (string, bool) {
	switch x := re.(type) {
	case *ssa.UnOp:
		if g, ok := x.X.(*ssa.Global); ok && x.Op == token.MUL {
			if v := a.w.globalInitValue(g); v != nil {
				return a.regexpPattern(v)
			}
		}
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok && x.Index == 0 {
			return a.regexpPattern(call)
		}
	case *ssa.Call:
		if sc := x.Call.StaticCallee(); sc != nil && len(x.Call.Args) == 1 {
			if id := a.w.identify(sc); id.ok && id.pkg == "regexp" && id.recv == "" && (id.name == "MustCompile" || id.name == "Compile") {
				return constString(x.Call.Args[0])
			}
		}
	}
	return "", false
}

// globalInitValue returns the one value stored into the package-level variable by its package initializer.
func (w *world) globalInitValue(g *ssa.Global) ssa.Value {
	if v, ok := w.globalInit[g]; ok {
		return v
	}
	var found ssa.Value
	count := 0
	if g.Pkg != nil {
		if init := g.Pkg.Func("init"); init != nil {
			for _, b := range init.Blocks {
				for _, in := range b.Instrs {
					if st, ok := in.(*ssa.Store); ok && st.Addr == g {
						found = st.Val
						count++
					}
				}
			}
		}
	}
	if count != 1 {
		found = nil
	}
	// Any other store to the variable, in any function, voids the proof.
	if found != nil {
		for _, fn := range w.nodes {
			for _, b := range fn.Blocks {
				for _, in := range b.Instrs {
					if st, ok := in.(*ssa.Store); ok && st.Addr == g && fn.Synthetic != "package initializer" {
						found = nil
					}
				}
			}
		}
	}
	w.globalInit[g] = found
	return found
}

// anchoredBoth reports whether every match of the pattern must start at the beginning and end at the end of
// the text: each top-level alternative begins with \A (^) and ends with \z ($), with no (?m).
func (w *world) anchoredBoth(pat string) bool {
	if v, ok := w.anchored[pat]; ok {
		return v
	}
	re, err := syntax.Parse(pat, syntax.Perl)
	ok := err == nil && begins(re) && ends(re)
	w.anchored[pat] = ok
	return ok
}

func begins(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpBeginText:
		return true
	case syntax.OpConcat:
		return len(re.Sub) > 0 && begins(re.Sub[0])
	case syntax.OpCapture:
		return begins(re.Sub[0])
	case syntax.OpAlternate:
		for _, s := range re.Sub {
			if !begins(s) {
				return false
			}
		}
		return len(re.Sub) > 0
	}
	return false
}

func ends(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpEndText:
		return true
	case syntax.OpConcat:
		return len(re.Sub) > 0 && ends(re.Sub[len(re.Sub)-1])
	case syntax.OpCapture:
		return ends(re.Sub[0])
	case syntax.OpAlternate:
		for _, s := range re.Sub {
			if !ends(s) {
				return false
			}
		}
		return len(re.Sub) > 0
	}
	return false
}
