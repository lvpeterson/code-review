// Package object turns the object-level results of the taint run into facts: object_id and model_write flows,
// the module structs a bind, persist or serializer call touches, and the structs a response writes.
//
// The package keeps no state of its own: every table lives in the per-run ctx. A function the analysis could not
// finish is listed by the taint run as limited; nothing here treats it as clean.
package object

import (
	"fmt"
	"go/types"
	"sort"

	"golang.org/x/tools/go/ssa"

	"github.com/appsec-review/go-ir/internal/facts"
	"github.com/appsec-review/go-ir/internal/ssair"
	"github.com/appsec-review/go-ir/internal/tables"
	"github.com/appsec-review/go-ir/internal/taint"
)

// Result is what Run adds to the fact document.
type Result struct {
	Flows     []facts.Flow
	Structs   []facts.Struct
	Responses []facts.Response
	Notes     []string
}

// ctx is the state of one Run.
type ctx struct {
	r       *ssair.Result
	tr      *taint.Result
	t       *tables.Tables
	modPkgs map[*types.Package]bool
	funcs   map[*ssa.Function]bool
}

// Run builds the object facts. tr may be nil (the taint run failed): then only structs and responses are
// produced, and the flows are the taint run's limited functions to report.
func Run(r *ssair.Result, tr *taint.Result, t *tables.Tables) Result {
	c := &ctx{r: r, tr: tr, t: t, modPkgs: map[*types.Package]bool{}, funcs: map[*ssa.Function]bool{}}
	for _, sp := range r.Packages {
		c.modPkgs[sp.Pkg] = true
	}
	for _, fn := range r.Funcs {
		c.funcs[fn] = true
	}
	var out Result
	if tr != nil {
		for i := range tr.ObjectFlows {
			f := &tr.ObjectFlows[i]
			if f.Source.Kind != "request" {
				continue
			}
			var ffs []*facts.Flow
			switch f.Class {
			case "object_id":
				ffs = c.objectID(f)
			case "model_write":
				if ff := c.modelWrite(f); ff != nil {
					ffs = append(ffs, ff)
				}
			}
			for _, ff := range ffs {
				out.Flows = append(out.Flows, *ff)
			}
		}
	}
	taint.SortFlows(out.Flows)
	out.Structs, out.Responses, out.Notes = c.structsAndResponses()
	return out
}

// ---- small helpers over the SSA program ----

// point returns the file and line of an instruction.
func (c *ctx) point(in ssa.Instruction) (string, int) { return c.r.Position(in.Pos()) }

// declPoint returns the declared function id and the innermost closure line of a function, as facts show them.
func (c *ctx) declPoint(fn *ssa.Function) (*string, *int) {
	id, cl := c.r.DeclID(fn)
	var idp *string
	var clp *int
	if id != "" {
		idp = &id
	}
	if cl != 0 {
		clp = &cl
	}
	return idp, clp
}

// callee names what a call invokes the way the catalog does.
type callee struct {
	ok       bool
	pkg      string
	recv     string
	name     string
	api      string
	hasRecv  bool
	variadic bool
	nparams  int
	stub     bool
	tpkg     *types.Package
}

func (c *ctx) calleeOf(cc *ssa.CallCommon) callee {
	if cc.IsInvoke() {
		return c.calleeObj(cc.Method)
	}
	if sc := cc.StaticCallee(); sc != nil {
		if o := sc.Origin(); o != nil {
			sc = o
		}
		obj, _ := sc.Object().(*types.Func)
		return c.calleeObj(obj)
	}
	return callee{}
}

func (c *ctx) calleeObj(obj *types.Func) callee {
	if obj == nil || obj.Pkg() == nil {
		return callee{}
	}
	sig, ok := obj.Type().(*types.Signature)
	if !ok {
		return callee{}
	}
	id := callee{ok: true, pkg: obj.Pkg().Path(), name: obj.Name(), variadic: sig.Variadic(), nparams: sig.Params().Len(),
		stub: c.r.Stubbed[obj.Pkg()], tpkg: obj.Pkg()}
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
			return callee{}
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

// operand returns the value at an operand position of a call (the receiver first, for a method).
func operand(cc *ssa.CallCommon, pos int) (ssa.Value, bool) {
	if cc.IsInvoke() {
		if pos == 0 {
			return cc.Value, true
		}
		if pos-1 >= 0 && pos-1 < len(cc.Args) {
			return cc.Args[pos-1], true
		}
		return nil, false
	}
	if pos >= 0 && pos < len(cc.Args) {
		return cc.Args[pos], true
	}
	return nil, false
}

// operands lists every operand of a call: the receiver of an invoke, then the arguments.
func operands(cc *ssa.CallCommon) []ssa.Value {
	var out []ssa.Value
	if cc.IsInvoke() {
		out = append(out, cc.Value)
	}
	return append(out, cc.Args...)
}

// argValues returns the values of the catalog positions of a row (0-based, receiver excluded). -1 means every
// variadic argument (the variadic slice) or, for a function that is not variadic, every argument.
func argValues(cc *ssa.CallCommon, id callee, positions []int) []ssa.Value {
	off := 0
	if id.hasRecv {
		off = 1
	}
	var out []ssa.Value
	for _, p := range positions {
		switch {
		case p >= 0:
			if v, ok := operand(cc, off+p); ok {
				out = append(out, v)
			}
		case id.variadic:
			if v, ok := operand(cc, off+id.nparams-1); ok {
				out = append(out, v)
			}
		default:
			for k := 0; ; k++ {
				v, ok := operand(cc, off+k)
				if !ok {
					break
				}
				out = append(out, v)
			}
		}
	}
	return out
}

func isErrorType(t types.Type) bool {
	return types.Identical(types.Unalias(t), types.Universe.Lookup("error").Type())
}

// structID returns the fact id of a named type (<import path>.<Name>).
func structID(n *types.Named) string {
	if o := n.Origin(); o != nil {
		n = o
	}
	obj := n.Obj()
	if obj.Pkg() == nil {
		return obj.Name()
	}
	return obj.Pkg().Path() + "." + obj.Name()
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func errf(format string, a ...any) string { return fmt.Sprintf(format, a...) }
