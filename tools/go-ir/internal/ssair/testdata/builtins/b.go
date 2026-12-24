package builtins

import "example.test/unknown"

var g unknown.T

// Plain functions that use only builtins stay analysed although the package has an unresolved import.
func MakeAppend() []int {
	s := make([]int, 0, 4)
	s = append(s, 1, 2)
	copy(s, s[:1])
	return s
}

func LenCap(m map[string]int) int {
	delete(m, "a")
	return len(m) + cap(make([]byte, 3))
}

func NewMin() (*int, int) { return new(int), min(1, 2) }

func Panicky() {
	defer func() { _ = recover() }()
	panic("x")
}

// Functions that use an unresolved value are limited, builtin or not.
func CallsLib() string { return unknown.Do("x") }

func LenOfVar() int { return len(g) }

func AppendLib() []int { return append([]int{}, unknown.Nums()...) }

func ParamType(x unknown.T) int { return len(x) }

func MakeOfLib() int {
	s := make([]unknown.T, 2)
	return len(s)
}
