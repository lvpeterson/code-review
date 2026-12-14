package main

import (
	"fmt"
	"iter"
)

// Server has a pointer method and a value method.
type Server struct{ name string }

// Pair is a generic type with a method.
type Pair[K comparable, V any] struct {
	k K
	v V
}

func (s *Server) Handle(arg string) func() string {
	return func() string { // closure-outer
		inner := func() string { return arg } // closure-inner
		return s.name + inner()
	}
}

func (s Server) Name() string { return s.name }

func (p *Pair[K, V]) Value() V { return p.v }

// Map is a generic function.
func Map[T, U any](xs []T, f func(T) U) []U {
	out := make([]U, 0, len(xs))
	for _, x := range xs {
		out = append(out, f(x))
	}
	return out
}

// Unused is generic and never instantiated.
func Unused[T any](x T) T { return x }

var packageLevel = func() string { return "x" } // closure-package

func Each(seq iter.Seq[int]) int {
	total := 0
	for v := range seq {
		total += v
	}
	return total
}

func init() { fmt.Println("a") }
func init() { fmt.Println("b") }

func _() {}

func main() {
	s := &Server{name: "s"}
	_ = s.Handle("x")()
	_ = s.Name()
	p := &Pair[string, int]{}
	_ = p.Value()
	_ = Map([]int{1}, func(i int) string { return fmt.Sprint(i) })
	_ = packageLevel()
	_ = Each(func(yield func(int) bool) { yield(1) })
}
