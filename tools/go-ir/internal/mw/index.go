package mw

import (
	"go/ast"
	"go/token"
	"go/types"
	"os"
	"strconv"

	"golang.org/x/tools/go/packages"

	"github.com/appsec-review/go-ir/internal/load"
)

// fileData is one parsed source file with its import names and (lazily) text.
type fileData struct {
	file    *ast.File
	tf      *token.File
	imports map[string]string // local name -> import path
	src     []byte
	loaded  bool
}

func (d *fileData) text(n ast.Node) string {
	if d == nil || d.tf == nil || n == nil {
		return ""
	}
	if !d.loaded {
		d.loaded = true
		d.src, _ = os.ReadFile(d.tf.Name())
	}
	so, eo := d.tf.Offset(n.Pos()), d.tf.Offset(n.End())
	if so < 0 || eo > len(d.src) || so > eo {
		return ""
	}
	return string(d.src[so:eo])
}

// rangeText is the source between the start of first and the end of last.
func (d *fileData) rangeText(first, last ast.Node) string {
	if d == nil || d.tf == nil || first == nil || last == nil {
		return ""
	}
	if !d.loaded {
		d.loaded = true
		d.src, _ = os.ReadFile(d.tf.Name())
	}
	so, eo := d.tf.Offset(first.Pos()), d.tf.Offset(last.End())
	if so < 0 || eo > len(d.src) || so > eo {
		return ""
	}
	return string(d.src[so:eo])
}

// unit is a function declaration or literal with a body.
type unit struct {
	node ast.Node // *ast.FuncDecl or *ast.FuncLit
	decl *ast.FuncDecl
	body *ast.BlockStmt
	file *fileData
	pkg  *packages.Package
}

func (u *unit) info() *types.Info {
	if u.pkg != nil && u.pkg.TypesInfo != nil {
		return u.pkg.TypesInfo
	}
	return &types.Info{}
}

type progIndex struct {
	byBody map[*ast.BlockStmt]*unit
	byObj  map[*types.Func]*unit
	byName map[string]map[string]*unit // package path -> declaration name -> first declaration
}

// indexKey is the private key of the index in load.Program.Aux, so the index
// lives and dies with its program.
type indexKey struct{}

// indexOf returns the program's index, building it on first use. Concurrent
// first calls may each build one; exactly one is stored and every caller gets
// it.
func indexOf(prog *load.Program) *progIndex {
	if v, ok := prog.Aux.Load(indexKey{}); ok {
		return v.(*progIndex)
	}
	v, _ := prog.Aux.LoadOrStore(indexKey{}, buildIndex(prog))
	return v.(*progIndex)
}

func buildIndex(prog *load.Program) *progIndex {
	ix := &progIndex{byBody: map[*ast.BlockStmt]*unit{}, byObj: map[*types.Func]*unit{},
		byName: map[string]map[string]*unit{}}
	for _, p := range prog.Variants() {
		for _, f := range p.Syntax {
			tf := prog.Fset.File(f.Pos())
			if tf == nil || prog.TestFiles[tf.Name()] {
				continue
			}
			fd := &fileData{file: f, tf: tf, imports: fileImports(f)}
			ast.Inspect(f, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.FuncDecl:
					if x.Body == nil {
						return true
					}
					u := &unit{node: x, decl: x, body: x.Body, file: fd, pkg: p}
					if _, dup := ix.byBody[x.Body]; !dup {
						ix.byBody[x.Body] = u
					}
					if p.TypesInfo != nil {
						if obj, ok := p.TypesInfo.Defs[x.Name].(*types.Func); ok {
							if _, dup := ix.byObj[obj]; !dup {
								ix.byObj[obj] = u
							}
						}
					}
					names := ix.byName[p.PkgPath]
					if names == nil {
						names = map[string]*unit{}
						ix.byName[p.PkgPath] = names
					}
					if _, dup := names[x.Name.Name]; !dup {
						names[x.Name.Name] = u
					}
				case *ast.FuncLit:
					if _, dup := ix.byBody[x.Body]; !dup {
						ix.byBody[x.Body] = &unit{node: x, body: x.Body, file: fd, pkg: p}
					}
				}
				return true
			})
		}
	}
	return ix
}

func fileImports(f *ast.File) map[string]string {
	out := map[string]string{}
	for _, spec := range f.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil || path == "" {
			continue
		}
		local := defaultName(path)
		if spec.Name != nil {
			local = spec.Name.Name
		}
		if local == "_" || local == "." {
			continue
		}
		out[local] = path
	}
	return out
}
