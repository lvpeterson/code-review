package mw

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"regexp"
	"strconv"
	"strings"
)

var paramNameRE = regexp.MustCompile(`^\w+$`)

// pkgNameOf is the import path when e names an imported package. Without type
// information (an unresolved import) it is "" and callers fall back to the
// identifier itself.
func pkgNameOf(e ast.Expr, info *types.Info) (path, ident string, ok bool) {
	id, isID := e.(*ast.Ident)
	if !isID {
		return "", "", false
	}
	if info != nil {
		if pn, isPkg := info.Uses[id].(*types.PkgName); isPkg {
			return pn.Imported().Path(), id.Name, true
		}
		if info.Uses[id] != nil || info.Defs[id] != nil {
			return "", id.Name, false // a variable or function, not a package
		}
	}
	return "", id.Name, true
}

func isJSONName(name string) bool { return strings.HasSuffix(name, "JSON") }

// ResponseKind is what a handler body writes: "json", "template", "mixed", or
// "" when neither shows.
func ResponseKind(body *ast.BlockStmt, info *types.Info) string {
	if body == nil {
		return ""
	}
	isJSON, isTpl := false, false
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			sel, ok := x.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch name := sel.Sel.Name; {
			case isJSONName(name):
				isJSON = true
			case name == "NewEncoder":
				if path, ident, isPkg := pkgNameOf(sel.X, info); isPkg && (path == "encoding/json" || (path == "" && ident == "json")) {
					isJSON = true
				}
			case name == "HTML", name == "Execute", name == "ExecuteTemplate":
				isTpl = true
			}
		case *ast.SelectorExpr:
			if path, ident, isPkg := pkgNameOf(x.X, info); isPkg {
				if strings.HasSuffix(path, "/template") || path == "template" || (path == "" && strings.HasSuffix(ident, "template")) {
					isTpl = true
				}
			}
		}
		return true
	})
	switch {
	case isJSON && isTpl:
		return "mixed"
	case isJSON:
		return "json"
	case isTpl:
		return "template"
	}
	return ""
}

func constStr(e ast.Expr, info *types.Info) (string, bool) {
	if info != nil {
		if tv, ok := info.Types[e]; ok && tv.Value != nil && tv.Value.Kind() == constant.String {
			return constant.StringVal(tv.Value), true
		}
	}
	if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		if v, err := strconv.Unquote(lit.Value); err == nil {
			return v, true
		}
	}
	return "", false
}

// ExtraParams lists the query and form keys a handler body reads by constant
// name (`c.Query("page")`, `c.PostForm(key)` with a constant key,
// `r.URL.Query().Get("q")`), first use first, without repeats.
func ExtraParams(body *ast.BlockStmt, info *types.Info) []string {
	out := []string{}
	if body == nil {
		return out
	}
	seen := map[string]bool{}
	add := func(arg ast.Expr) {
		if v, ok := constStr(arg, info); ok && paramNameRE.MatchString(v) && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch sel.Sel.Name {
		case "Query", "PostForm":
			add(call.Args[0])
		case "Get":
			// r.URL.Query().Get("x")
			if q, ok := sel.X.(*ast.CallExpr); ok && len(q.Args) == 0 {
				if qs, ok := q.Fun.(*ast.SelectorExpr); ok && qs.Sel.Name == "Query" {
					if u, ok := qs.X.(*ast.SelectorExpr); ok && u.Sel.Name == "URL" {
						add(call.Args[0])
					}
				}
			}
		}
		return true
	})
	return out
}
