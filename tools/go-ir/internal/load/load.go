// Package load discovers the Go modules under a scan root and loads their
// packages with go/packages: syntax, types and imports, errors tolerated.
// Loading never downloads anything and never runs target code; the caller
// (the Python side) supplies a hermetic environment, and Load adds defensive
// settings of its own.
package load

import (
	"fmt"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/mod/modfile"
	"golang.org/x/tools/go/packages"

	"github.com/appsec-review/go-ir/internal/facts"
	"github.com/appsec-review/go-ir/internal/stubs"
)

// Variants lists the loaded packages with the plain variants first. A package with tests is there twice, with
// two sets of syntax and type objects; a reference from another package names an object of the plain one.
func (p *Program) Variants() []*packages.Package {
	return append(append([]*packages.Package{}, p.Plain...), p.Packages...)
}

// Program is the result of loading every module under a root. It must not be
// copied by value after first use (Aux holds a lock).
type Program struct {
	// Root is the absolute scan root.
	Root string
	// Modules lists the discovered modules, sorted by directory.
	Modules []facts.Module
	// Packages holds module packages only (never dependencies). The test
	// variant of a package replaces its plain variant; external _test
	// packages are kept. Files ending in _test.go are listed in TestFiles.
	Packages []*packages.Package
	// Plain holds the non-test variant of every module package, sorted by
	// import path: the variant the importing packages were type-checked
	// against. A package that has _test.go files appears here without them
	// and in Packages with them. External _test packages are not listed.
	Plain []*packages.Package
	// Fset is the file set the packages were parsed with.
	Fset *token.FileSet
	// TestFiles is the set of absolute _test.go paths that were loaded.
	TestFiles map[string]bool
	// Unresolved holds module paths of imports that failed to resolve,
	// sorted and unique.
	Unresolved []string
	// Diagnostics holds "<rel file>:<line>: <msg>" load problems; a failed
	// load reads "load failed: <module dir>: <err>".
	Diagnostics []string
	// Notes holds "load-failed <module dir>" for every module whose package
	// load failed (its go.mod requires are then reported as unresolved).
	Notes []string
	// Aux is derived data owned by analysis packages; freed with the program.
	Aux sync.Map

	universe map[*packages.Package]*Universe
}

// Universe is the set of packages of one go/packages load, by import path.
// Packages of one load share their *types.Package values, so anything that
// is type-checked again against them (stubs, re-checked module packages) must
// take its standard library packages from the same Universe.
type Universe struct {
	byPath map[string]*packages.Package
}

// Package returns the loaded non-test package with the given import path, or
// nil.
func (u *Universe) Package(importPath string) *packages.Package {
	if u == nil {
		return nil
	}
	return u.byPath[importPath]
}

// UniverseOf returns the load that produced a module package, or nil.
func (p *Program) UniverseOf(pkg *packages.Package) *Universe { return p.universe[pkg] }

// Rel returns path relative to the scan root with forward slashes.
func (p *Program) Rel(path string) string {
	return relPath(p.Root, path)
}

var skippedDirs = map[string]bool{"vendor": true, "testdata": true}

// Load loads every module under root, leaving out the directories in skip
// (relative to root, matched as path prefixes).
func Load(root string, skip []string) (*Program, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	if st, err := os.Stat(abs); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("root %s is not a directory", root)
	}
	prog := &Program{Root: abs, TestFiles: map[string]bool{}, Fset: token.NewFileSet(),
		universe: map[*packages.Package]*Universe{}}
	skipList := normalizeSkip(skip)

	dirs, err := discoverModules(abs, skipList)
	if err != nil {
		return nil, err
	}
	requires := map[string]bool{}
	modPaths := map[string]bool{}
	modReqs := map[string][]string{}
	for _, d := range dirs {
		mod, reqs, perr := readModule(abs, d)
		modReqs[relPath(abs, d)] = reqs
		if perr != nil {
			prog.Diagnostics = append(prog.Diagnostics,
				fmt.Sprintf("%s:1: %v", joinRel(relPath(abs, d), "go.mod"), perr))
		}
		if mod != nil {
			prog.Modules = append(prog.Modules, *mod)
			if mod.Path != "" {
				modPaths[mod.Path] = true
			}
			for _, r := range reqs {
				requires[r] = true
			}
		}
	}
	sort.Slice(prog.Modules, func(i, j int) bool { return prog.Modules[i].Dir < prog.Modules[j].Dir })
	if len(dirs) == 0 {
		if hasGoFiles(abs, skipList) {
			prog.Diagnostics = append(prog.Diagnostics, "load failed: .: no go.mod under root")
			prog.Notes = append(prog.Notes, "load-failed .")
		}
		return prog, nil
	}

	workspace := fileExists(filepath.Join(abs, "go.work"))
	type unit struct {
		dir      string
		patterns []string
	}
	var units []unit
	if workspace {
		// One load from the root; one pattern per discovered module.
		var pats []string
		for _, d := range dirs {
			rel := relPath(abs, d)
			if rel == "." {
				pats = append(pats, "./...")
			} else {
				pats = append(pats, "./"+rel+"/...")
			}
		}
		units = []unit{{dir: abs, patterns: pats}}
	} else {
		for _, d := range dirs {
			units = append(units, unit{dir: d, patterns: []string{"./..."}})
		}
	}

	unresolved := map[string]bool{}
	diagSeen := map[string]bool{}
	pkgByKey := map[string]*packages.Package{}
	plainByKey := map[string]*packages.Package{}
	var pkgOrder []string

	std, stdErr := stdLister()
	if stdErr != nil {
		prog.Diagnostics = append(prog.Diagnostics, fmt.Sprintf(
			"go.mod:1: std package list unavailable: %s; non-dotted imports classified conservatively",
			firstLine(stdErr.Error())))
	}
	isThirdParty := func(importPath string) bool {
		if importPath == "C" || importPath == "unsafe" || inModules(importPath, modPaths) {
			return false
		}
		if stdErr != nil {
			// Conservative: a failing import outside the analysed modules is
			// reported, never dropped.
			return true
		}
		return !std[importPath]
	}
	failed := map[string]bool{}
	markFailed := func(dir string, err error) {
		rel := relPath(abs, dir)
		if failed[rel] {
			return
		}
		failed[rel] = true
		prog.Diagnostics = append(prog.Diagnostics, fmt.Sprintf("load failed: %s: %s", rel, firstLine(err.Error())))
		prog.Notes = append(prog.Notes, "load-failed "+rel)
		for _, r := range modReqs[rel] {
			unresolved[moduleOf(r, requires)] = true
		}
	}
	runUnit := func(u unit, ws bool) ([]*packages.Package, error) {
		cfg := &packages.Config{
			Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax | packages.NeedTypes |
				packages.NeedTypesInfo | packages.NeedDeps | packages.NeedImports | packages.NeedModule,
			Dir:   u.dir,
			Tests: true,
			Env:   Env(ws),
			Fset:  prog.Fset,
		}
		// The standard packages the bundled stubs import are loaded with the
		// target, so stubs and target share one *types.Package for each.
		return packages.Load(cfg, append(append([]string{}, u.patterns...), stubs.StdImports()...)...)
	}
	accept := func(pkgs []*packages.Package) {
		uni := &Universe{byPath: map[string]*packages.Package{}}
		packages.Visit(pkgs, nil, func(p *packages.Package) {
			if strings.Contains(p.ID, " [") || strings.HasSuffix(p.ID, ".test") || p.PkgPath == "" {
				return
			}
			if _, dup := uni.byPath[p.PkgPath]; !dup {
				uni.byPath[p.PkgPath] = p
			}
		})
		// Unresolved imports can sit anywhere in the dependency graph.
		packages.Visit(pkgs, nil, func(p *packages.Package) {
			collectUnresolved(p, isThirdParty, requires, unresolved)
		})
		for _, p := range pkgs {
			if p.ID == "" || packageDir(p) == "" {
				if !strings.HasSuffix(p.ID, ".test") {
					modDir := abs
					if p.Module != nil && p.Module.Dir != "" {
						modDir = p.Module.Dir
					}
					prog.Diagnostics = append(prog.Diagnostics, fmt.Sprintf("%s:1: package %q dropped: no ID or directory",
						joinRel(relPath(abs, modDir), "go.mod"), p.PkgPath))
				}
				continue
			}
			if !isModulePackage(p, abs, skipList) {
				continue
			}
			prog.universe[p] = uni
			key := plainID(p.ID)
			prev, seen := pkgByKey[key]
			if !seen {
				pkgOrder = append(pkgOrder, key)
			}
			if !strings.Contains(p.ID, " [") && plainByKey[key] == nil {
				plainByKey[key] = p
			}
			// A test variant is a superset of the plain variant.
			if !seen || (strings.Contains(p.ID, " [") && !strings.Contains(prev.ID, " [")) {
				pkgByKey[key] = p
			}
		}
	}

	for _, u := range units {
		pkgs, lerr := runUnit(u, workspace)
		if lerr == nil {
			accept(pkgs)
			continue
		}
		if !workspace {
			markFailed(u.dir, lerr)
			continue
		}
		// Workspace: the single root load failed; retry module by module, each
		// on its own (workspace off) so one bad module does not hide the rest.
		for _, d := range dirs {
			mpkgs, merr := runUnit(unit{dir: d, patterns: []string{"./..."}}, false)
			if merr != nil {
				markFailed(d, merr)
				continue
			}
			accept(mpkgs)
		}
	}

	sort.Strings(pkgOrder)
	for _, key := range pkgOrder {
		p := pkgByKey[key]
		prog.Packages = append(prog.Packages, p)
		if pl := plainByKey[key]; pl != nil {
			prog.Plain = append(prog.Plain, pl)
		}
		for _, list := range [][]string{p.GoFiles, p.CompiledGoFiles} {
			for _, f := range list {
				if strings.HasSuffix(f, "_test.go") {
					prog.TestFiles[f] = true
				}
			}
		}
		for _, e := range p.Errors {
			if d, ok := diagnostic(abs, p, e); ok && !diagSeen[d] {
				diagSeen[d] = true
				prog.Diagnostics = append(prog.Diagnostics, d)
			}
		}
	}
	for m := range unresolved {
		prog.Unresolved = append(prog.Unresolved, m)
	}
	sort.Strings(prog.Unresolved)
	sort.Strings(prog.Diagnostics)
	sort.Strings(prog.Notes)
	return prog, nil
}

// Env is the environment for running go: the caller's environment plus
// defensive settings: no network, no toolchain switch, no cgo, no user go.env,
// no external package driver, no exec hooks from GOFLAGS, and no workspace
// unless the root has one. Later entries win.
func Env(workspace bool) []string {
	env := append([]string{}, os.Environ()...)
	env = append(env, "GOPROXY=off", "GOTOOLCHAIN=local", "CGO_ENABLED=0", "GOENV=off",
		"GOPACKAGESDRIVER=off", "GOFLAGS="+safeGoflags(os.Getenv("GOFLAGS")))
	if !workspace {
		env = append(env, "GOWORK=off")
	}
	return env
}

// stdLister lists the standard library import paths; a variable so tests can
// force the failure path.
var stdLister = stdPackages

// stdPackages returns the standard library import paths of the local Go.
func stdPackages() (map[string]bool, error) {
	dir, err := os.MkdirTemp("", "go-ir-std-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	env := append(Env(false), "GOFLAGS=")
	pkgs, err := packages.Load(&packages.Config{Mode: packages.NeedName, Dir: dir, Env: env}, "std")
	if err != nil {
		return nil, err
	}
	if len(pkgs) == 0 {
		return nil, fmt.Errorf("go list std returned no packages")
	}
	set := map[string]bool{}
	for _, p := range pkgs {
		set[p.PkgPath] = true
	}
	return set, nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, 10); i >= 0 {
		return s[:i]
	}
	return s
}

// hasGoFiles reports whether any .go file sits under root outside vendor,
// testdata, hidden and skipped directories.
func hasGoFiles(root string, skip []string) bool {
	found := false
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || found {
			return nil
		}
		if d.IsDir() {
			if path != root {
				name := d.Name()
				if skippedDirs[name] || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || skipped(relPath(root, path), skip) {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), ".go") {
			found = true
		}
		return nil
	})
	return found
}

func safeGoflags(flags string) string {
	var keep []string
	for _, tok := range strings.Fields(flags) {
		bare := strings.TrimLeft(tok, "-")
		if tok == "-mod=mod" || strings.HasPrefix(bare, "toolexec") || strings.HasPrefix(bare, "exec") {
			continue
		}
		keep = append(keep, tok)
	}
	return strings.Join(keep, " ")
}

func normalizeSkip(skip []string) []string {
	var out []string
	for _, s := range skip {
		s = filepath.ToSlash(filepath.Clean(s))
		s = strings.TrimPrefix(s, "./")
		s = strings.TrimSuffix(s, "/")
		if s == "" || s == "." {
			continue
		}
		out = append(out, s)
	}
	return out
}

func skipped(rel string, skip []string) bool {
	for _, s := range skip {
		if rel == s || strings.HasPrefix(rel, s+"/") {
			return true
		}
	}
	return false
}

func discoverModules(root string, skip []string) ([]string, error) {
	var dirs []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entry: leave it out, never crash
		}
		if d.IsDir() {
			if path != root {
				name := d.Name()
				if skippedDirs[name] || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
					return filepath.SkipDir
				}
				if skipped(relPath(root, path), skip) {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if d.Name() == "go.mod" {
			dirs = append(dirs, filepath.Dir(path))
		}
		return nil
	})
	sort.Strings(dirs)
	return dirs, err
}

func readModule(root, dir string) (*facts.Module, []string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return nil, nil, err
	}
	f, perr := modfile.ParseLax("go.mod", data, nil)
	if f == nil {
		return nil, nil, fmt.Errorf("unreadable go.mod: %v", perr)
	}
	mod := &facts.Module{
		Dir:      relPath(root, dir),
		Requires: [][2]string{},
		Producer: "go-ir",
	}
	if f.Module != nil {
		mod.Path = f.Module.Mod.Path
	}
	if f.Go != nil {
		mod.Go = f.Go.Version
	}
	if f.Toolchain != nil {
		tc := f.Toolchain.Name
		mod.Toolchain = &tc
	}
	var reqs []string
	for _, r := range f.Require {
		mod.Requires = append(mod.Requires, [2]string{r.Mod.Path, r.Mod.Version})
		reqs = append(reqs, r.Mod.Path)
	}
	if perr != nil {
		return mod, reqs, fmt.Errorf("go.mod: %v", perr)
	}
	return mod, reqs, nil
}

func isModulePackage(p *packages.Package, root string, skip []string) bool {
	if p.ID == "" || strings.HasSuffix(p.ID, ".test") {
		return false // synthetic test main
	}
	dir := packageDir(p)
	if dir == "" {
		return false
	}
	rel := relPath(root, dir)
	if !withinRoot(rel) || skipped(rel, skip) {
		return false
	}
	for _, seg := range strings.Split(rel, "/") {
		if skippedDirs[seg] {
			return false
		}
	}
	return true
}

func withinRoot(rel string) bool {
	return rel != ".." && !strings.HasPrefix(rel, "../") && !filepath.IsAbs(rel)
}

func packageDir(p *packages.Package) string {
	for _, list := range [][]string{p.GoFiles, p.CompiledGoFiles, p.OtherFiles, p.IgnoredFiles} {
		if len(list) > 0 {
			return filepath.Dir(list[0])
		}
	}
	for _, e := range p.Errors {
		if file, _ := splitPos(e.Pos); file != "" && filepath.IsAbs(file) {
			return filepath.Dir(file)
		}
	}
	return ""
}

func plainID(id string) string {
	if i := strings.Index(id, " ["); i >= 0 {
		return id[:i]
	}
	return id
}

var (
	reCouldNotImport = regexp.MustCompile(`could not import (\S+) \(`)
	reProviding      = regexp.MustCompile(`(?:providing|provides) package (\S+?)(?:[ ;:)(]|$)`)
	reCannotFind     = regexp.MustCompile(`cannot find package "?([^"\s]+)"?`)
	reNotInStd       = regexp.MustCompile(`package (\S+) is not in std`)
	rePathTail       = regexp.MustCompile(`[,.:;]+$`)
	reVersionElem    = regexp.MustCompile(`^v[0-9]+$`)
)

// collectUnresolved records module paths of imports that failed to resolve.
func collectUnresolved(p *packages.Package, isThirdParty func(string) bool, requires map[string]bool, out map[string]bool) {
	add := func(importPath string) {
		importPath = rePathTail.ReplaceAllString(strings.Trim(importPath, `"`), "")
		if importPath == "" || !isThirdParty(importPath) {
			return
		}
		out[moduleOf(importPath, requires)] = true
	}
	// A dependency go list could not find or load at all: it has errors and
	// no source files.
	if len(p.Errors) > 0 && len(p.GoFiles) == 0 && len(p.CompiledGoFiles) == 0 && p.PkgPath != "" {
		for _, e := range p.Errors {
			if e.Kind == packages.ListError || e.Kind == packages.UnknownError {
				add(p.PkgPath)
				break
			}
		}
	}
	for _, e := range p.Errors {
		switch e.Kind {
		case packages.TypeError, packages.ListError, packages.UnknownError:
		default:
			continue
		}
		for _, re := range []*regexp.Regexp{reCouldNotImport, reProviding, reCannotFind, reNotInStd} {
			for _, m := range re.FindAllStringSubmatch(e.Msg, -1) {
				add(m[1])
			}
		}
	}
}

func inModules(importPath string, modPaths map[string]bool) bool {
	for m := range modPaths {
		if importPath == m || strings.HasPrefix(importPath, m+"/") {
			return true
		}
	}
	return false
}

// moduleOf maps an import path to its module path: the longest go.mod require
// that prefixes it, else a host-style guess (three elements for the common
// code hosts and golang.org/x, otherwise two).
func moduleOf(importPath string, requires map[string]bool) string {
	best := ""
	for r := range requires {
		if (importPath == r || strings.HasPrefix(importPath, r+"/")) && len(r) > len(best) {
			best = r
		}
	}
	if best != "" {
		return best
	}
	parts := strings.Split(importPath, "/")
	n := 2
	switch parts[0] {
	case "github.com", "gitlab.com", "bitbucket.org", "sr.ht":
		n = 3
	case "golang.org":
		if len(parts) > 1 && parts[1] == "x" {
			n = 3
		}
	}
	if n > len(parts) {
		n = len(parts)
	}
	// Keep a major-version suffix with its module (example.com/m/v2/pkg).
	if n < len(parts) && reVersionElem.MatchString(parts[n]) {
		n++
	}
	return strings.Join(parts[:n], "/")
}

func diagnostic(root string, p *packages.Package, e packages.Error) (string, bool) {
	file, line := splitPos(e.Pos)
	msg := strings.TrimSpace(e.Msg)
	if msg == "" {
		return "", false
	}
	if i := strings.IndexByte(msg, '\n'); i >= 0 {
		msg = msg[:i]
	}
	if file == "" {
		dir := packageDir(p)
		if dir == "" {
			dir = root
		}
		file = filepath.Join(dir, "go.mod")
		line = 1
	}
	if line == 0 {
		line = 1
	}
	return fmt.Sprintf("%s:%d: %s", relPath(root, file), line, msg), true
}

// splitPos splits "file:line:col" (the file may hold a drive letter).
func splitPos(pos string) (string, int) {
	if pos == "" || pos == "-" {
		return "", 0
	}
	parts := strings.Split(pos, ":")
	var nums []int
	for len(parts) > 1 && len(nums) < 2 {
		n, err := strconv.Atoi(parts[len(parts)-1])
		if err != nil {
			break
		}
		nums = append([]int{n}, nums...)
		parts = parts[:len(parts)-1]
	}
	line := 0
	if len(nums) > 0 {
		line = nums[0]
	}
	return strings.Join(parts, ":"), line
}

func relPath(root, path string) string {
	if !filepath.IsAbs(path) {
		return filepath.ToSlash(path)
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return filepath.ToSlash(path)
	}
	return filepath.ToSlash(rel)
}

func joinRel(dir, name string) string {
	if dir == "." || dir == "" {
		return name
	}
	return dir + "/" + name
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}
