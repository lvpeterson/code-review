package load

import (
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

type stdKey struct{}

type stdInfo struct {
	cache sync.Map
}

// IsStandard reports whether an import path is a package of the Go standard library, as the loader saw it: the
// package was loaded, belongs to no module, and its files are under GOROOT. A dot in the path decides nothing: a
// private module may have a path such as "corp/kit". A path the loader never saw (an unresolved import, a stub)
// is not standard.
func (p *Program) IsStandard(path string) bool {
	v, _ := p.Aux.LoadOrStore(stdKey{}, &stdInfo{})
	si := v.(*stdInfo)
	if r, ok := si.cache.Load(path); ok {
		return r.(bool)
	}
	std := p.isStandard(si, path)
	si.cache.Store(path, std)
	return std
}

func (p *Program) isStandard(si *stdInfo, path string) bool {
	if path == "unsafe" {
		return true
	}
	seen := map[*Universe]bool{}
	var unis []*Universe
	for _, u := range p.universe {
		if u != nil && !seen[u] {
			seen[u] = true
			unis = append(unis, u)
		}
	}
	root := ""
	for _, u := range unis {
		if os := u.byPath["os"]; os != nil && os.Module == nil {
			if d := packageDir(os); d != "" {
				root = filepath.Dir(d)
				break
			}
		}
	}
	if root == "" {
		root = filepath.Join(runtime.GOROOT(), "src")
	}
	for _, u := range unis {
		pk := u.byPath[path]
		if pk == nil {
			continue
		}
		if pk.Module != nil {
			return false
		}
		d := packageDir(pk)
		if d == "" {
			return false
		}
		rel, err := filepath.Rel(root, d)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	return false
}
