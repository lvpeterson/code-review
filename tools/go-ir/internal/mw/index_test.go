package mw

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
	"weak"

	"github.com/appsec-review/go-ir/internal/load"
)

// tinyProgram loads a one-file module. It does not keep the program.
func tinyProgram(t *testing.T) *load.Program {
	t.Helper()
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOTOOLCHAIN", "local")
	t.Setenv("GOFLAGS", "")
	t.Setenv("GOENV", "off")
	t.Setenv("GOMODCACHE", t.TempDir())
	dir := t.TempDir()
	write := func(name, src string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.test/idx\n\ngo 1.21\n")
	write("main.go", "package main\n\nfunc helper() int { return 1 }\n\nfunc main() { _ = func() int { return helper() } }\n")
	prog, err := load.Load(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	return prog
}

func TestIndexIsBuiltOncePerProgram(t *testing.T) {
	a, b := tinyProgram(t), tinyProgram(t)
	ia := indexOf(a)
	if len(ia.byBody) == 0 || len(ia.byName["example.test/idx"]) == 0 {
		t.Fatalf("index is empty: %d bodies", len(ia.byBody))
	}
	if indexOf(a) != ia {
		t.Fatal("second call built a new index for the same program")
	}
	if indexOf(b) == ia {
		t.Fatal("two programs share one index")
	}
}

func TestIndexFirstUseIsConcurrentSafe(t *testing.T) {
	prog := tinyProgram(t)
	const n = 16
	got := make([]*progIndex, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			got[i] = indexOf(prog)
		}()
	}
	close(start)
	wg.Wait()
	for i := 1; i < n; i++ {
		if got[i] != got[0] {
			t.Fatalf("goroutine %d got a different index", i)
		}
	}
}

// loadAndIndex builds an index for a fresh program and returns only a weak
// pointer to it, so the caller keeps nothing alive.
//
//go:noinline
func loadAndIndex(t *testing.T) weak.Pointer[load.Program] {
	prog := tinyProgram(t)
	if len(indexOf(prog).byBody) == 0 {
		t.Error("index is empty")
	}
	return weak.Make(prog)
}

func TestIndexIsFreedWithItsProgram(t *testing.T) {
	wp := loadAndIndex(t)
	for i := 0; i < 100 && wp.Value() != nil; i++ {
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}
	if wp.Value() != nil {
		t.Fatal("the program is still reachable after its last reference was dropped")
	}
}
