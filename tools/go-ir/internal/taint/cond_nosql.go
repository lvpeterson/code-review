package taint

import (
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// nosql_filter: a document passed to a database as a filter, pipeline or update is safe from injected operators
// only when it is a literal whose keys are all constants, none of them an operator that runs code, and every
// value that is not itself such a literal has a scalar type (a string, a number, a bool, a time or an ObjectID):
// a scalar cannot carry an operator. A document, map or slice of unknown content, a tainted key, an interface
// value of unknown type, or anything this walk does not understand keeps the flow.

func forbiddenKeys() []string { return []string{"$where", "$expr", "$function", "$accumulator"} }

func forbiddenKey(k string) bool {
	l := strings.ToLower(k)
	for _, f := range forbiddenKeys() {
		if strings.Contains(l, f) {
			return true
		}
	}
	return false
}

// scalarOK are the named types of the Mongo drivers that hold one plain value.
func scalarOK(k string) bool {
	switch k {
	case "ObjectID", "ObjectId", "Decimal128", "DateTime", "Timestamp":
		return true
	}
	return false
}

func mongoPkgs() []string {
	return []string{"go.mongodb.org/mongo-driver", "gopkg.in/mgo.v2", "github.com/globalsign/mgo"}
}

func isMongoPkg(p string) bool {
	for _, m := range mongoPkgs() {
		if strings.HasPrefix(p, m) {
			return true
		}
	}
	return false
}

// scalarType reports whether no value of the type can carry a query operator.
func scalarType(t types.Type, seen map[types.Type]bool) bool {
	t = types.Unalias(t)
	if seen[t] {
		return true
	}
	seen[t] = true
	if n, ok := t.(*types.Named); ok && n.Obj().Pkg() != nil {
		p := n.Obj().Pkg().Path()
		switch {
		case p == "time" && n.Obj().Name() == "Time":
			return true
		case isMongoPkg(p) && strings.Contains(p, "bson"):
			return scalarOK(n.Obj().Name())
		case isMongoPkg(p):
			return false
		}
	}
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Info()&(types.IsString|types.IsNumeric|types.IsBoolean) != 0
	case *types.Pointer:
		return scalarType(u.Elem(), seen)
	case *types.Array:
		return scalarType(u.Elem(), seen)
	case *types.Slice:
		return scalarType(u.Elem(), seen)
	case *types.Struct:
		for i := 0; i < u.NumFields(); i++ {
			if strings.Contains(u.Tag(i), "$") || !scalarType(u.Field(i).Type(), seen) {
				return false
			}
		}
		return true
	}
	return false
}

// nosqlCheck verifies one argument of one call.
type nosqlCheck struct {
	call ssa.CallInstruction
	seen map[ssa.Value]bool
}

func (c *condCtx) nosqlFilter() decision {
	v, ok := c.operand(c.f.SSAArg)
	if !ok {
		return decision{}
	}
	if !topLiteral(v) {
		return decision{}
	}
	n := &nosqlCheck{call: c.call, seen: map[ssa.Value]bool{}}
	if n.value(v, nil, 0) {
		return decision{drop: true}
	}
	return decision{}
}

// topLiteral reports whether the argument is a document: a map or list built here, or a struct. A lone string or
// number is not a filter this walk judges.
func topLiteral(v ssa.Value) bool {
	for {
		switch x := v.(type) {
		case *ssa.MakeInterface:
			v = x.X
			continue
		case *ssa.ChangeType:
			v = x.X
			continue
		case *ssa.MakeMap, *ssa.Slice:
			return true
		}
		_, isStruct := deref(v.Type()).Underlying().(*types.Struct)
		return isStruct
	}
}

// value reports whether v is safe. parent is the literal that v is an element of (nil for the argument).
func (n *nosqlCheck) value(v ssa.Value, parent ssa.Value, depth int) bool {
	if depth > 12 || v == nil {
		return false
	}
	switch x := v.(type) {
	case *ssa.Const:
		return true
	case *ssa.MakeInterface:
		if !n.closed(x, parent) {
			return false
		}
		return n.value(x.X, parent, depth+1)
	case *ssa.ChangeType:
		if !n.closed(x, parent) {
			return false
		}
		return n.value(x.X, parent, depth+1)
	case *ssa.MakeMap:
		return n.mapLit(x, parent, depth)
	case *ssa.Slice:
		return n.sliceLit(x, parent, depth)
	}
	if isInterfaceType(v.Type()) {
		return false
	}
	switch types.Unalias(v.Type()).Underlying().(type) {
	case *types.Map, *types.Slice:
		return false
	}
	return scalarType(v.Type(), map[types.Type]bool{})
}

// closed reports whether every use of a value that holds a literal is the call, or the placing of it into its
// parent literal: nothing else could change it after the checks.
func (n *nosqlCheck) closed(v ssa.Value, parent ssa.Value) bool {
	for _, r := range *v.Referrers() {
		switch x := r.(type) {
		case *ssa.DebugRef:
		case *ssa.MakeInterface:
			if !n.closed(x, parent) {
				return false
			}
		case *ssa.ChangeType:
			if !n.closed(x, parent) {
				return false
			}
		case *ssa.MapUpdate:
			if parent == nil || x.Map != parent || x.Value != v {
				return false
			}
		case *ssa.Store:
			if parent == nil || x.Val != v || addrRoot(x.Addr) != parent {
				return false
			}
		case ssa.CallInstruction:
			if ssa.Instruction(x) != ssa.Instruction(n.call) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// addrRoot returns the allocation an element address belongs to.
func addrRoot(v ssa.Value) ssa.Value {
	for {
		switch x := v.(type) {
		case *ssa.IndexAddr:
			v = x.X
		case *ssa.FieldAddr:
			v = x.X
		default:
			return v
		}
	}
}

func (n *nosqlCheck) mapLit(m *ssa.MakeMap, parent ssa.Value, depth int) bool {
	if n.seen[m] {
		return false
	}
	n.seen[m] = true
	for _, r := range *m.Referrers() {
		switch x := r.(type) {
		case *ssa.MapUpdate:
			if x.Map != ssa.Value(m) {
				// m is itself a value of another map: only its parent literal may hold it
				if parent == nil || x.Map != parent || x.Value != ssa.Value(m) {
					return false
				}
				continue
			}
			k, ok := constString(x.Key)
			if !ok || forbiddenKey(k) {
				return false
			}
			if !n.value(x.Value, m, depth+1) {
				return false
			}
		case *ssa.Lookup, *ssa.DebugRef:
		case *ssa.Store:
			// an element of a list literal
			if parent == nil || x.Val != ssa.Value(m) || addrRoot(x.Addr) != parent {
				return false
			}
		case *ssa.MakeInterface, *ssa.ChangeType:
			if !n.closed(x.(ssa.Value), parent) {
				return false
			}
		case ssa.CallInstruction:
			if _, ok := x.Common().Value.(*ssa.Builtin); ok {
				switch x.Common().Value.(*ssa.Builtin).Name() {
				case "len", "delete":
					continue
				}
				return false
			}
			if ssa.Instruction(x) != ssa.Instruction(n.call) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// sliceLit checks a slice made from an array allocated here: bson.D, bson.A, a list of documents or a pipeline.
func (n *nosqlCheck) sliceLit(s *ssa.Slice, parent ssa.Value, depth int) bool {
	al, ok := s.X.(*ssa.Alloc)
	if !ok || s.Low != nil || s.High != nil || s.Max != nil {
		return false
	}
	if n.seen[al] {
		return false
	}
	n.seen[al] = true
	if !n.closed(s, parent) {
		return false
	}
	for _, r := range *al.Referrers() {
		switch x := r.(type) {
		case *ssa.Slice:
			if x != s {
				return false
			}
		case *ssa.IndexAddr:
			if !n.element(x, al, depth) {
				return false
			}
		case *ssa.DebugRef:
		default:
			return false
		}
	}
	return true
}

// element checks the stores into one element of an array (or into a field of a struct element).
func (n *nosqlCheck) element(addr ssa.Value, root ssa.Value, depth int) bool {
	var refs []ssa.Instruction
	switch x := addr.(type) {
	case *ssa.IndexAddr:
		refs = *x.Referrers()
	case *ssa.FieldAddr:
		refs = *x.Referrers()
	default:
		return false
	}
	for _, r := range refs {
		switch x := r.(type) {
		case *ssa.Store:
			if x.Addr != addr {
				return false
			}
			if fa, ok := addr.(*ssa.FieldAddr); ok && isKeyField(fa) {
				k, ok := constString(x.Val)
				if !ok || forbiddenKey(k) {
					return false
				}
				continue
			}
			if u, ok := x.Val.(*ssa.UnOp); ok && u.Op == token.MUL {
				// an element built in a local variable and copied in
				if a, ok := u.X.(*ssa.Alloc); ok {
					if !n.structAlloc(a, depth+1) {
						return false
					}
					continue
				}
			}
			if !n.value(x.Val, root, depth+1) {
				return false
			}
		case *ssa.FieldAddr:
			if !n.element(x, root, depth) {
				return false
			}
		case *ssa.DebugRef:
		case *ssa.UnOp:
		default:
			return false
		}
	}
	return true
}

// structAlloc checks a struct built in a local variable: its fields are stored one by one.
func (n *nosqlCheck) structAlloc(a *ssa.Alloc, depth int) bool {
	if n.seen[a] {
		return false
	}
	n.seen[a] = true
	for _, r := range *a.Referrers() {
		switch x := r.(type) {
		case *ssa.FieldAddr:
			if !n.element(x, a, depth) {
				return false
			}
		case *ssa.UnOp, *ssa.DebugRef:
		default:
			return false
		}
	}
	return true
}

// isKeyField reports whether the address is the Key field of a document element (bson.E).
func isKeyField(fa *ssa.FieldAddr) bool {
	t := deref(fa.X.Type())
	st, ok := t.Underlying().(*types.Struct)
	if !ok || fa.Field < 0 || fa.Field >= st.NumFields() {
		return false
	}
	return strings.EqualFold(st.Field(fa.Field).Name(), "Key")
}
