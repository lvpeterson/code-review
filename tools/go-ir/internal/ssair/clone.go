package ssair

import (
	"go/ast"
	"reflect"
)

// cloner deep-copies AST nodes. Positions are kept, so the copy maps to the
// same lines as the original. Resolver data (ast.Object, ast.Scope) is not
// copied: go/types does not use it. Sharing inside the tree (an ImportSpec in
// File.Imports and in its GenDecl) is kept, and the original is never
// modified.
type cloner struct {
	memo map[uintptr]reflect.Value
	// after is called for every copied pointer to an AST node, with the
	// original and its copy, and may edit the copy.
	after func(orig, cp reflect.Value)
}

var (
	objType   = reflect.TypeOf((*ast.Object)(nil))
	scopeType = reflect.TypeOf((*ast.Scope)(nil))
)

func newCloner(after func(orig, cp reflect.Value)) *cloner {
	return &cloner{memo: map[uintptr]reflect.Value{}, after: after}
}

func (c *cloner) files(in []*ast.File) []*ast.File {
	out := make([]*ast.File, len(in))
	for i, f := range in {
		out[i] = c.clone(reflect.ValueOf(f)).Interface().(*ast.File)
	}
	return out
}

func (c *cloner) clone(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Ptr:
		if v.IsNil() {
			return v
		}
		if v.Type() == objType || v.Type() == scopeType {
			return reflect.Zero(v.Type())
		}
		if cp, ok := c.memo[v.Pointer()]; ok {
			return cp
		}
		cp := reflect.New(v.Type().Elem())
		c.memo[v.Pointer()] = cp
		cp.Elem().Set(c.clone(v.Elem()))
		if c.after != nil {
			c.after(v, cp)
		}
		return cp
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		cp := reflect.New(v.Type()).Elem()
		cp.Set(c.clone(v.Elem()))
		return cp
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		cp := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			cp.Index(i).Set(c.clone(v.Index(i)))
		}
		return cp
	case reflect.Struct:
		cp := reflect.New(v.Type()).Elem()
		for i := 0; i < v.NumField(); i++ {
			if !cp.Field(i).CanSet() {
				continue // unexported fields hold no AST data
			}
			cp.Field(i).Set(c.clone(v.Field(i)))
		}
		return cp
	default:
		return v
	}
}
