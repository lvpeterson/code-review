package routes

import (
	"go/ast"
	"go/token"
	"go/types"
	"strconv"
	"strings"

	"github.com/appsec-review/go-ir/internal/tables"
)

// supported lists the frameworks the helper extracts routers for.
var supported = map[string]bool{
	"net_http": true, "gin": true, "echo": true, "chi": true,
	"gorilla_mux": true, "fiber": true, "grpc": true,
}

// typeKinds maps a catalog router type name to the router kind it gives. Types
// of router_types that are not listed (http.Server, gorilla Route, echo Router)
// are not routers.
var typeKinds = map[string]map[string]string{
	"net_http":    {"ServeMux": "mux"},
	"gin":         {"Engine": "engine", "RouterGroup": "group", "IRouter": "group", "IRoutes": "group"},
	"echo":        {"Echo": "app", "Group": "group"},
	"chi":         {"Mux": "mux", "Router": "mux", "Routes": "mux"},
	"gorilla_mux": {"Router": "mux"},
	"fiber":       {"App": "app", "Router": "group", "Group": "group"},
	"grpc":        {"Server": "grpc_server", "ServiceRegistrar": "grpc_server"},
}

// groupKinds are the group-like methods that return a router sharing the
// receiver's registrations.
var groupKinds = map[string]bool{"group": true, "inline_group": true, "subrouter_fn": true, "with": true}

func importMatches(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// frameworkFor returns the catalog framework for an import path (longest
// prefix wins) or "".
func frameworkFor(t *tables.Tables, path string) string {
	best, bestLen := "", -1
	for name, fw := range t.Frameworks {
		for _, p := range fw.ImportPaths {
			if importMatches(path, p) && len(p) > bestLen {
				best, bestLen = name, len(p)
			}
		}
	}
	return best
}

// typeOrigin reports the framework and router kind when typ is (a pointer to)
// a catalog router type of a catalog import path.
func typeOrigin(t *tables.Tables, typ types.Type) (fw, kind string, ok bool) {
	if typ == nil {
		return "", "", false
	}
	typ = types.Unalias(typ)
	if p, isPtr := typ.(*types.Pointer); isPtr {
		typ = types.Unalias(p.Elem())
	}
	named, isNamed := typ.(*types.Named)
	if !isNamed || named.Obj() == nil || named.Obj().Pkg() == nil {
		return "", "", false
	}
	fw = frameworkFor(t, named.Obj().Pkg().Path())
	if !supported[fw] {
		return "", "", false
	}
	name := named.Obj().Name()
	listed := false
	for _, rt := range t.Frameworks[fw].RouterTypes {
		listed = listed || rt == name
	}
	k := typeKinds[fw][name]
	if !listed || k == "" {
		return "", "", false
	}
	return fw, k, true
}

func validType(typ types.Type) bool {
	if typ == nil {
		return false
	}
	b, ok := typ.(*types.Basic)
	return !ok || b.Kind() != types.Invalid
}

// Of reports the framework and kind of the router that expr evaluates to.
// It is resolved (resolution "type") when the expression's type is (a pointer
// to) a catalog router type in a catalog import path. Otherwise it falls back
// to names (resolution "name"): the file's import aliases and the defining
// assignment, constructor call or parameter type of an identifier inside the
// enclosing function.
func Of(t *tables.Tables, expr ast.Expr, info *types.Info, file *ast.File) (framework, kind, resolution string, ok bool) {
	return originOf(t, expr, info, []*ast.File{file}, file)
}

func originOf(t *tables.Tables, expr ast.Expr, info *types.Info, files []*ast.File, file *ast.File) (string, string, string, bool) {
	if info != nil {
		if fw, kind, ok := typeOrigin(t, info.TypeOf(expr)); ok {
			return fw, kind, "type", true
		}
	}
	n := nameOrigin{t: t, imports: fileImports(file, info), files: files}
	if fw, kind, ok := n.expr(expr, enclosingDecl(file, expr.Pos()), 0); ok {
		return fw, kind, "name", true
	}
	return "", "", "", false
}

// fileImports maps the local name of each import of the file to its path.
func fileImports(file *ast.File, info *types.Info) map[string]string {
	out := map[string]string{}
	if file == nil {
		return out
	}
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil || path == "" {
			continue
		}
		name := defaultImportName(path)
		if spec.Name != nil {
			name = spec.Name.Name
		} else if info != nil {
			// A package that failed to import gets a fake one named after the
			// last path element ("v5"); only a real package's name counts.
			if pn := info.PkgNameOf(spec); pn != nil && pn.Name() != "" && pn.Imported() != nil &&
				len(pn.Imported().Scope().Names()) > 0 {
				name = pn.Name()
			}
		}
		if name != "_" && name != "." {
			out[name] = path
		}
	}
	return out
}

func defaultImportName(path string) string {
	parts := strings.Split(path, "/")
	name := parts[len(parts)-1]
	if len(parts) > 1 && isMajorVersion(name) {
		name = parts[len(parts)-2]
	}
	if i := strings.LastIndex(name, ".v"); i > 0 && isDigits(name[i+2:]) {
		name = name[:i]
	}
	return strings.ReplaceAll(name, "-", "_")
}

func isMajorVersion(s string) bool {
	return len(s) > 1 && s[0] == 'v' && isDigits(s[1:])
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func enclosingDecl(file *ast.File, pos token.Pos) *ast.FuncDecl {
	if file == nil {
		return nil
	}
	for _, d := range file.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Pos() <= pos && pos <= fd.End() {
			return fd
		}
	}
	return nil
}

// nameOrigin resolves router origins without type information.
type nameOrigin struct {
	t       *tables.Tables
	imports map[string]string
	files   []*ast.File
}

func (n nameOrigin) expr(e ast.Expr, scope *ast.FuncDecl, depth int) (string, string, bool) {
	if depth > 4 {
		return "", "", false
	}
	switch x := e.(type) {
	case *ast.ParenExpr:
		return n.expr(x.X, scope, depth)
	case *ast.StarExpr:
		return n.expr(x.X, scope, depth)
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			return n.expr(x.X, scope, depth)
		}
	case *ast.CallExpr:
		return n.call(x, scope, depth)
	case *ast.Ident:
		if _, isImport := n.imports[x.Name]; isImport {
			return "", "", false
		}
		return n.ident(x.Name, scope, depth)
	case *ast.SelectorExpr:
		return n.field(x.Sel.Name)
	}
	return "", "", false
}

// typeExpr is the origin of a declared type expression (`*gin.Engine`).
func (n nameOrigin) typeExpr(e ast.Expr) (string, string, bool) {
	for {
		switch x := e.(type) {
		case *ast.StarExpr:
			e = x.X
			continue
		case *ast.ParenExpr:
			e = x.X
			continue
		case *ast.SelectorExpr:
			id, ok := x.X.(*ast.Ident)
			if !ok {
				return "", "", false
			}
			path, ok := n.imports[id.Name]
			if !ok {
				return "", "", false
			}
			fw := frameworkFor(n.t, path)
			if !supported[fw] {
				return "", "", false
			}
			listed := false
			for _, rt := range n.t.Frameworks[fw].RouterTypes {
				listed = listed || rt == x.Sel.Name
			}
			kind := typeKinds[fw][x.Sel.Name]
			return fw, kind, listed && kind != ""
		}
		return "", "", false
	}
}

func (n nameOrigin) call(c *ast.CallExpr, scope *ast.FuncDecl, depth int) (string, string, bool) {
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok {
		return "", "", false
	}
	if id, ok := sel.X.(*ast.Ident); ok {
		if path, isImport := n.imports[id.Name]; isImport {
			fw := frameworkFor(n.t, path)
			if supported[fw] {
				if kind, ok := n.t.Frameworks[fw].Constructors[sel.Sel.Name]; ok {
					return fw, kind, true
				}
			}
			return "", "", false
		}
	}
	root := sel.X
	for {
		call, ok := root.(*ast.CallExpr)
		if !ok {
			break
		}
		rs, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			root = nil
			break
		}
		root = rs.X
	}
	if root == nil {
		return "", "", false
	}
	fw, _, ok := n.expr(root, scope, depth+1)
	if !ok {
		return "", "", false
	}
	if g, ok := n.t.Frameworks[fw].GroupMethods[sel.Sel.Name]; ok && groupKinds[g.Kind] {
		return fw, "group", true
	}
	if fw == "gorilla_mux" && sel.Sel.Name == "Subrouter" {
		return fw, "subrouter", true
	}
	return "", "", false
}

func (n nameOrigin) ident(name string, scope *ast.FuncDecl, depth int) (string, string, bool) {
	if depth > 4 {
		return "", "", false
	}
	var roots []ast.Node
	if scope != nil {
		roots = append(roots, scope)
	}
	for _, f := range n.files {
		roots = append(roots, f)
	}
	for _, root := range roots {
		var fw, kind string
		found := false
		ast.Inspect(root, func(node ast.Node) bool {
			if found {
				return false
			}
			switch x := node.(type) {
			case *ast.Field:
				for _, nm := range x.Names {
					if nm.Name == name {
						if f, k, ok := n.typeExpr(x.Type); ok {
							fw, kind, found = f, k, true
						}
					}
				}
			case *ast.ValueSpec:
				for i, nm := range x.Names {
					if nm.Name != name {
						continue
					}
					if x.Type != nil {
						if f, k, ok := n.typeExpr(x.Type); ok {
							fw, kind, found = f, k, true
							continue
						}
					}
					if i < len(x.Values) {
						if f, k, ok := n.expr(x.Values[i], scope, depth+1); ok {
							fw, kind, found = f, k, true
						}
					}
				}
			case *ast.AssignStmt:
				if len(x.Lhs) == len(x.Rhs) {
					for i, l := range x.Lhs {
						if id, ok := l.(*ast.Ident); ok && id.Name == name {
							if f, k, ok := n.expr(x.Rhs[i], scope, depth+1); ok {
								fw, kind, found = f, k, true
							}
						}
					}
				}
			}
			return !found
		})
		if found {
			return fw, kind, true
		}
	}
	return "", "", false
}

// field is the origin of a struct field by name: the first struct in the
// files with a field of that name whose declared type is a catalog router.
func (n nameOrigin) field(name string) (string, string, bool) {
	for _, f := range n.files {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, sp := range gd.Specs {
				ts, ok := sp.(*ast.TypeSpec)
				if !ok {
					continue
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok {
					continue
				}
				for _, fl := range st.Fields.List {
					for _, nm := range fl.Names {
						if nm.Name == name {
							if fw, k, ok := n.typeExpr(fl.Type); ok {
								return fw, k, true
							}
						}
					}
				}
			}
		}
	}
	return "", "", false
}
