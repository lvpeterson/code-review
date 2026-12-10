// Package stubs bundles declaration-only stand-ins for the third-party
// libraries named in the taint catalog. They are written by hand from each
// library's public API: declarations only, every function body is
// panic("stub"), no library code is copied.
//
// A stub is used only when the real package does not resolve (see
// ssair.Recheck). It is never used for route or auth facts. Directory names
// under _src are full import paths, major-version element included, so
// github.com/labstack/echo/v4 and .../v5 are different stubs and a path with
// another major version has no stub: Lookup never maps one major to another.
// The "_" prefix keeps the sources out of ./... .
package stubs

import (
	"embed"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
)

//go:embed all:_src
var src embed.FS

const root = "_src"

// Lookup returns the files (base name to content) of the stub for importPath.
// The match is exact: the import path, with its /vN element if it has one.
func Lookup(importPath string) (files map[string]string, ok bool) {
	if importPath == "" || strings.Contains(importPath, "..") || strings.HasPrefix(importPath, "/") {
		return nil, false
	}
	dir := path.Join(root, importPath)
	entries, err := fs.ReadDir(src, dir)
	if err != nil {
		return nil, false
	}
	files = map[string]string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		b, err := fs.ReadFile(src, path.Join(dir, e.Name()))
		if err != nil {
			return nil, false
		}
		files[e.Name()] = string(b)
	}
	return files, len(files) > 0
}

// Paths lists the import path of every stub, sorted.
func Paths() []string {
	var out []string
	_ = fs.WalkDir(src, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") {
			return nil
		}
		out = append(out, path.Dir(strings.TrimPrefix(p, root+"/")))
		return nil
	})
	sort.Strings(out)
	uniq := out[:0]
	for i, p := range out {
		if i == 0 || p != out[i-1] {
			uniq = append(uniq, p)
		}
	}
	return uniq
}

var (
	stdOnce sync.Once
	stdList []string
)

// StdImports lists the standard library packages the stubs import, sorted.
// Adding them to the load patterns makes stubs and the target share one
// *types.Package for each of them.
func StdImports() []string {
	stdOnce.Do(func() {
		set := map[string]bool{}
		for _, sp := range Paths() {
			files, _ := Lookup(sp)
			for name, text := range files {
				f, err := parser.ParseFile(token.NewFileSet(), name, text, parser.ImportsOnly)
				if err != nil {
					continue
				}
				for _, imp := range f.Imports {
					p, err := strconv.Unquote(imp.Path.Value)
					if err != nil || p == "unsafe" {
						continue
					}
					if first, _, _ := strings.Cut(p, "/"); !strings.Contains(first, ".") {
						set[p] = true
					}
				}
			}
		}
		for p := range set {
			stdList = append(stdList, p)
		}
		sort.Strings(stdList)
	})
	return append([]string(nil), stdList...)
}
