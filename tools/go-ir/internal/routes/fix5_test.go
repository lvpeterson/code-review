package routes

import "testing"

// useConditional wraps a statement shape before r.Use(auth) and reports the Use's
// conditional flag.
func useConditional(t *testing.T, shape string) bool {
	t.Helper()
	r := one(t, "gin", "package main\n\nimport (\n\t\"log\"\n\n\t\"github.com/gin-gonic/gin\"\n)\n\nvar _ = log.Println\n\n"+
		"func main() {\n\tr := gin.Default()\n\txs := []bool{}\n\toff := false\n\t_, _ = xs, off\n"+
		shape+"\n\tr.Use(auth)\n\tr.GET(\"/x\", h)\n}\n\n"+ginHandle)
	for _, u := range r.Uses {
		if u.Middleware.Name == "auth" {
			return u.Conditional
		}
	}
	dump(t, r)
	t.Fatal("no auth use found")
	return false
}

func TestEarlyExitInLabelledStatementsAndBareBlocks(t *testing.T) {
	for _, c := range []struct {
		name, shape string
		want        bool
	}{
		{"labelled loop return", "outer:\n for _, x := range xs { if x { return } }", true},
		{"bare block return", "{\n if off { return }\n}", true},
		{"nested bare blocks", "{ { if off { return } } }", true},
		{"labelled switch return", "sw:\n switch { case off: return }", true},
		{"labelled block return", "blk:\n {\n if off { return }\n }", true},
		{"break to outer label from bare block", "outer:\n for _, x := range xs {\n { if x { break outer } }\n }\n", false},
		{"break to own label", "outer:\n for _, x := range xs { for { if x { break outer } } }", false},
		{"continue own label", "outer:\n for _, x := range xs { if x { continue outer } }", false},
		{"bare block no exit", "{\n log.Println(off)\n}", false},
		{"func literal return in block", "{\n f := func() { return }\n f()\n}", false},
		{"bare block goto", "{\n if off { goto end }\n}\nend:", true},
	} {
		if got := useConditional(t, c.shape); got != c.want {
			t.Errorf("%s: conditional = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestUseInsideBlockAfterEarlyExit(t *testing.T) {
	for _, c := range []struct {
		name, body string
		want       bool
	}{
		{"bare block after exit", "{\n\t\tif off { return }\n\t\tr.Use(auth)\n\t}", true},
		{"labelled block after exit", "blk:\n\t{\n\t\tif off { return }\n\t\tr.Use(auth)\n\t}", true},
		{"plain bare block", "{\n\t\tr.Use(auth)\n\t}", false},
	} {
		r := one(t, "gin", ginHead+"func main() {\n\tr := gin.Default()\n\toff := false\n\t"+c.body+"\n\tr.GET(\"/x\", h)\n\t_ = off\n}\n\n"+ginHandle)
		if len(r.Uses) != 1 || r.Uses[0].Conditional != c.want {
			dump(t, r)
			t.Errorf("%s: want one use with conditional=%v", c.name, c.want)
		}
	}
}
