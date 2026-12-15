package watch

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/appsec-review/go-ir/internal/facts"
)

// maxText is the longest Value.text, in characters.
const maxText = 120

// maxVarDepth bounds the chain of package variables that are initialised from one another.
const maxVarDepth = 8

var verbRE = regexp.MustCompile(`%[-+# 0-9.*]*[vsw]`)

var errorIface = types.Universe.Lookup("error").Type().Underlying().(*types.Interface)

func unparen(e ast.Expr) ast.Expr {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = p.X
	}
}

// constText formats a constant: strings unquoted, everything else as ExactString.
func constText(v constant.Value) string {
	if v.Kind() == constant.String {
		return constant.StringVal(v)
	}
	return v.ExactString()
}

// lit returns the constant an expression stands for. isStr is true for a string constant or a []byte
// conversion of one. The type checker's constants cover named constants and constant conversions; a
// []byte("lit") conversion and a package-level variable that is assigned only in its initialiser are
// resolved here.
func (r *runner) lit(info *types.Info, e ast.Expr, depth int) (val string, isStr, ok bool) {
	e = unparen(e)
	if tv, found := info.Types[e]; found && tv.Value != nil {
		return constText(tv.Value), tv.Value.Kind() == constant.String, true
	}
	switch x := e.(type) {
	case *ast.CallExpr:
		if len(x.Args) == 1 && isByteSlice(unparen(x.Fun)) {
			if s, str, ok := r.lit(info, x.Args[0], depth); ok && str {
				return s, true, true
			}
		}
	case *ast.Ident, *ast.SelectorExpr:
		if depth >= maxVarDepth {
			return "", false, false
		}
		id := identOf(x)
		if id == nil {
			return "", false, false
		}
		v, _ := info.Uses[id].(*types.Var)
		if v == nil || v.IsField() || v.Pkg() == nil || v.Parent() != v.Pkg().Scope() || r.mutated[v.Pos()] {
			return "", false, false
		}
		if vi, found := r.inits[v.Pos()]; found {
			return r.lit(vi.info, vi.expr, depth+1)
		}
	}
	return "", false, false
}

// identOf is the identifier an expression names: the name itself, or the selected name of pkg.Name.
func identOf(e ast.Expr) *ast.Ident {
	switch x := e.(type) {
	case *ast.Ident:
		return x
	case *ast.SelectorExpr:
		return x.Sel
	}
	return nil
}

func isByteSlice(e ast.Expr) bool {
	at, ok := e.(*ast.ArrayType)
	if !ok || at.Len != nil {
		return false
	}
	id, ok := at.Elt.(*ast.Ident)
	return ok && (id.Name == "byte" || id.Name == "uint8")
}

// value describes an expression.
func (fc *fileCtx) value(e ast.Expr) facts.Value {
	v := facts.Value{Kind: "other", Text: fc.text(e), Names: fc.names(e)}
	if t := fc.typeString(e); t != "" {
		v.Type = &t
	}
	core := unparen(e)
	switch x := core.(type) {
	case *ast.FuncLit:
		v.Kind = "func"
		s, en := fc.line(x.Pos()), fc.line(x.End())
		v.Span = &[2]int{s, en}
		v.Returns = fc.returns(x)
	case *ast.CompositeLit:
		v.Kind = "composite"
		v.Items = fc.items(x)
	case *ast.UnaryExpr:
		if cl, ok := unparen(x.X).(*ast.CompositeLit); ok && x.Op == token.AND {
			v.Kind = "composite"
			v.Items = fc.items(cl)
		}
	}
	if v.Kind == "other" {
		if fc.isNil(core) {
			v.Kind = "nil"
		} else if s, _, ok := fc.r.lit(fc.info, core, 0); ok {
			v.Kind = "const"
			v.Const = s
		}
	}
	v.ErrorText = fc.errorText(e)
	return v
}

// items are the element values of a slice, array or map literal.
func (fc *fileCtx) items(cl *ast.CompositeLit) []facts.Value {
	if !fc.isSeqOrMap(cl) {
		return nil
	}
	out := make([]facts.Value, 0, len(cl.Elts))
	for _, el := range cl.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			el = kv.Value
		}
		out = append(out, fc.value(el))
	}
	return out
}

func (fc *fileCtx) isSeqOrMap(cl *ast.CompositeLit) bool {
	if t := fc.typeOf(cl); t != nil {
		switch types.Unalias(t).Underlying().(type) {
		case *types.Slice, *types.Array, *types.Map:
			return true
		case *types.Struct:
			return false
		}
	}
	switch cl.Type.(type) {
	case *ast.ArrayType, *ast.MapType:
		return true
	}
	return false
}

func (fc *fileCtx) isNil(e ast.Expr) bool {
	if tv, ok := fc.info.Types[e]; ok && tv.IsNil() {
		return true
	}
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "nil" && (fc.info.Uses[id] == nil || fc.info.Uses[id] == types.Universe.Lookup("nil"))
}

// returns lists the results of every return statement of a function literal as strings (a constant, or
// "nil"). It is nil when any result is not constant, or a return has no results.
func (fc *fileCtx) returns(fl *ast.FuncLit) *[]string {
	out := []string{}
	ok := true
	ast.Inspect(fl.Body, func(n ast.Node) bool {
		if !ok {
			return false
		}
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			if len(x.Results) == 0 {
				ok = false
				return false
			}
			for _, res := range x.Results {
				res = unparen(res)
				if fc.isNil(res) {
					out = append(out, "nil")
				} else if s, _, c := fc.r.lit(fc.info, res, 0); c {
					out = append(out, s)
				} else {
					ok = false
				}
			}
		}
		return true
	})
	if !ok {
		return nil
	}
	return &out
}

// names lists the identifier and selector names of an expression in source order, a selector chain
// innermost first (cfg.Password is cfg, Password). A function literal contributes the names of its body, a
// composite literal those of its type.
func (fc *fileCtx) names(e ast.Expr) []string {
	var out []string
	add := func(id *ast.Ident) {
		if id.Name == "_" {
			return
		}
		if o := fc.info.Uses[id]; o != nil {
			if o.Parent() == types.Universe {
				return
			}
		} else if id.Name == "nil" || id.Name == "true" || id.Name == "false" || id.Name == "iota" {
			return
		}
		out = append(out, id.Name)
	}
	var visit func(n ast.Node) bool
	visit = func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			ast.Inspect(x.Body, visit)
			return false
		case *ast.CompositeLit:
			if x.Type != nil {
				ast.Inspect(x.Type, visit)
			}
			return false
		case *ast.SelectorExpr:
			ast.Inspect(x.X, visit)
			add(x.Sel)
			return false
		case *ast.Ident:
			add(x)
		}
		return true
	}
	ast.Inspect(e, visit)
	return out
}

// text is the source text of an expression on one line, at most maxText characters.
func (fc *fileCtx) text(e ast.Expr) string {
	var s string
	if fc.src != nil && fc.tf != nil {
		a, b := fc.tf.Offset(e.Pos()), fc.tf.Offset(e.End())
		if a >= 0 && a <= b && b <= len(fc.src) {
			s = string(fc.src[a:b])
		}
	}
	if s == "" {
		s = types.ExprString(e)
	}
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > maxText {
		s = string([]rune(s)[:maxText])
	}
	return s
}

func (fc *fileCtx) typeOf(e ast.Expr) types.Type {
	tv, ok := fc.info.Types[e]
	if !ok || tv.Type == nil {
		return nil
	}
	if b, ok := tv.Type.(*types.Basic); ok && b.Kind() == types.Invalid {
		return nil
	}
	return tv.Type
}

func qualifier(p *types.Package) string { return p.Path() }

func (fc *fileCtx) typeString(e ast.Expr) string {
	t := fc.typeOf(e)
	if t == nil {
		return ""
	}
	return types.TypeString(t, qualifier)
}

// implementsError is true for a type with an Error() string method (pointer receivers included).
func implementsError(t types.Type) bool {
	if t == nil {
		return false
	}
	if types.Implements(t, errorIface) {
		return true
	}
	if _, isPtr := t.Underlying().(*types.Pointer); !isPtr {
		if _, isIface := t.Underlying().(*types.Interface); !isIface {
			return types.Implements(types.NewPointer(t), errorIface)
		}
	}
	return false
}

// errorText is true when the expression calls Error() on an error value or formats one with a %v, %s or %w
// verb (fmt.Sprintf and its relatives). A concatenation holds it when either side does.
func (fc *fileCtx) errorText(e ast.Expr) bool {
	switch x := unparen(e).(type) {
	case *ast.BinaryExpr:
		return x.Op == token.ADD && (fc.errorText(x.X) || fc.errorText(x.Y))
	case *ast.CallExpr:
		if sel, ok := unparen(x.Fun).(*ast.SelectorExpr); ok && sel.Sel.Name == "Error" && len(x.Args) == 0 {
			t := fc.typeOf(sel.X)
			return t == nil || implementsError(t) // an unknown type: assume the usual meaning
		}
		pkg, _, name, _, ok := fc.callee(x)
		if !ok || pkg != "fmt" {
			return false
		}
		first := -1 // index of the format string, -1 when the function has none
		switch name {
		case "Sprintf", "Errorf", "Printf":
			first = 0
		case "Fprintf":
			first = 1
		case "Sprint", "Sprintln", "Fprint", "Fprintln", "Print", "Println":
		default:
			return false
		}
		from := 0
		if first >= 0 {
			if first >= len(x.Args) {
				return false
			}
			format, isStr, ok := fc.r.lit(fc.info, x.Args[first], 0)
			if !ok || !isStr || !verbRE.MatchString(format) {
				return false
			}
			from = first + 1
		} else if strings.HasPrefix(name, "F") {
			from = 1
		}
		for _, a := range x.Args[min(from, len(x.Args)):] {
			if implementsError(fc.typeOf(a)) || fc.errorText(a) {
				return true
			}
		}
	}
	return false
}
