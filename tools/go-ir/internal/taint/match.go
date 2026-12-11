package taint

import (
	"go/constant"
	"go/types"
	"strconv"

	"golang.org/x/tools/go/ssa"
)

// calleeID is how the catalog sees a call target: the package that declares it, the type that declares the
// method (without "*"), and its name. Generic functions are known by their plain name.
type calleeID struct {
	ok       bool
	pkg      string
	recv     string
	name     string
	api      string // display text such as (*sql.DB).Query
	hasRecv  bool
	variadic bool
	nparams  int // parameters without the receiver
	stub     bool
	tpkg     *types.Package
}

func (w *world) identifyObj(obj *types.Func) calleeID {
	if obj == nil || obj.Pkg() == nil {
		return calleeID{}
	}
	sig, ok := obj.Type().(*types.Signature)
	if !ok {
		return calleeID{}
	}
	id := calleeID{ok: true, pkg: obj.Pkg().Path(), name: obj.Name(), variadic: sig.Variadic(), nparams: sig.Params().Len(),
		stub: w.r.Stubbed[obj.Pkg()], tpkg: obj.Pkg()}
	pkgName := obj.Pkg().Name()
	if rv := sig.Recv(); rv != nil {
		id.hasRecv = true
		t := rv.Type()
		ptr := false
		if p, ok := types.Unalias(t).(*types.Pointer); ok {
			t, ptr = p.Elem(), true
		}
		n, ok := types.Unalias(t).(*types.Named)
		if !ok {
			return calleeID{} // a method of an unnamed interface: the catalog cannot name it
		}
		id.recv = n.Obj().Name()
		if ptr {
			id.api = "(*" + pkgName + "." + id.recv + ")." + obj.Name()
		} else {
			id.api = "(" + pkgName + "." + id.recv + ")." + obj.Name()
		}
		return id
	}
	id.api = pkgName + "." + obj.Name()
	return id
}

// identify names a function the way the catalog does. Closures, wrappers and thunks have no catalog name.
func (w *world) identify(fn *ssa.Function) calleeID {
	if fn == nil {
		return calleeID{}
	}
	if o := fn.Origin(); o != nil {
		fn = o
	}
	obj, _ := fn.Object().(*types.Func)
	return w.identifyObj(obj)
}

// namedStruct returns the named type behind a pointer or value type, or nil.
func namedOf(t types.Type) *types.Named {
	t = types.Unalias(t)
	if p, ok := t.(*types.Pointer); ok {
		t = types.Unalias(p.Elem())
	}
	n, _ := t.(*types.Named)
	return n
}

// ---- type classes ----

// pointerish reports whether values of the type share their contents when copied.
func pointerish(t types.Type) bool {
	if isReflectValue(t) {
		return true // a reflect.Value stands for the thing it points at: its setters write there
	}
	switch types.Unalias(t).Underlying().(type) {
	case *types.Pointer, *types.Slice, *types.Map, *types.Chan, *types.Interface, *types.Signature:
		return true
	}
	if _, ok := types.Unalias(t).(*types.TypeParam); ok {
		return true
	}
	return false
}

// isNumericClean reports whether values of the type are clean for every class except object_id and model_write:
// integers, floats, booleans and complex numbers, but not byte and rune (which can rebuild a string).
func isNumericClean(t types.Type) bool {
	b, ok := types.Unalias(t).Underlying().(*types.Basic)
	if !ok {
		return false
	}
	if b.Info()&(types.IsInteger|types.IsFloat|types.IsBoolean|types.IsComplex) == 0 {
		return false
	}
	switch b.Kind() {
	case types.Uint8, types.Int32, types.UntypedRune:
		return false
	}
	return true
}

// isIntegerType reports whether the type is an integer type, byte and rune included.
func isIntegerType(t types.Type) bool {
	b, ok := types.Unalias(t).Underlying().(*types.Basic)
	return ok && b.Info()&types.IsInteger != 0
}

func isErrorType(t types.Type) bool {
	return types.Identical(types.Unalias(t), types.Universe.Lookup("error").Type())
}

func isStringType(t types.Type) bool {
	b, ok := types.Unalias(t).Underlying().(*types.Basic)
	return ok && b.Info()&types.IsString != 0
}

// ptrPaths lists the paths below a value of the type at which a pointer-like value sits (up to maxDepth).
func (w *world) ptrPaths(t types.Type) []string {
	if ps, ok := w.ptrPathCache[t]; ok {
		return ps
	}
	var out []string
	var walk func(t types.Type, prefix string, depth int)
	walk = func(t types.Type, prefix string, depth int) {
		if depth >= maxDepth {
			return
		}
		switch u := types.Unalias(t).Underlying().(type) {
		case *types.Struct:
			for i := 0; i < u.NumFields(); i++ {
				ft := u.Field(i).Type()
				p := joinPath(prefix, fieldStep(i))
				if pointerish(ft) {
					out = append(out, p)
				} else {
					walk(ft, p, depth+1)
				}
			}
		case *types.Array:
			p := joinPath(prefix, "[]")
			if pointerish(u.Elem()) {
				out = append(out, p)
			} else {
				walk(u.Elem(), p, depth+1)
			}
		}
	}
	walk(t, "", 0)
	w.ptrPathCache[t] = out
	return out
}

func fieldStep(i int) string { return "f" + strconv.Itoa(i) }

// constString returns the value of a constant string operand.
func constString(v ssa.Value) (string, bool) {
	c, ok := unwrapConst(v).(*ssa.Const)
	if !ok || c.Value == nil || c.Value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(c.Value), true
}

// unwrapConst looks through the conversions that only change a constant's type.
func unwrapConst(v ssa.Value) ssa.Value {
	for {
		switch x := v.(type) {
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		case *ssa.Convert:
			if _, isConst := x.X.(*ssa.Const); !isConst {
				return v
			}
			v = x.X
		default:
			return v
		}
	}
}

func isNonNilConst(v ssa.Value) bool {
	c, ok := unwrapConst(v).(*ssa.Const)
	return ok && c.Value != nil
}

// funcName names a function for a hop note.
func funcName(fn *ssa.Function) string {
	if fn == nil {
		return ""
	}
	if o := fn.Origin(); o != nil {
		fn = o
	}
	return fn.RelString(nil)
}

// fieldName returns the name of field i of the struct a (pointer to a) type points at.
func fieldName(t types.Type, i int) string {
	t = types.Unalias(t)
	if p, ok := t.(*types.Pointer); ok {
		t = types.Unalias(p.Elem())
	}
	if st, ok := t.Underlying().(*types.Struct); ok && i >= 0 && i < st.NumFields() {
		return st.Field(i).Name()
	}
	return ""
}

// isReflectValue reports whether t is reflect.Value.
func isReflectValue(t types.Type) bool {
	n, ok := types.Unalias(t).(*types.Named)
	return ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "reflect" && n.Obj().Name() == "Value"
}
