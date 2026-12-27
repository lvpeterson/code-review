package taint

import (
	"fmt"
	"strings"
	"testing"
)

const a2Src = `package a2wrap

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
)

func Gz(w http.ResponseWriter, r *http.Request) {
	g := gzip.NewWriter(w)
	g.Write([]byte(r.FormValue("a"))) // @gz
	g.Close()
}

func Wrapped(w http.ResponseWriter, r *http.Request) {
	var wc io.Writer = struct{ io.Writer }{w}
	io.Copy(wc, strings.NewReader(r.FormValue("b"))) // @wr
}

func Buf(w http.ResponseWriter, r *http.Request) {
	bw := bufio.NewWriter(w)
	bw.WriteString(r.FormValue("c")) // @bw
	bw.Flush()
}

var pool = sync.Pool{New: func() any { return gzip.NewWriter(nil) }}

func Pooled(w http.ResponseWriter, r *http.Request) {
	zw := pool.Get().(*gzip.Writer)
	zw.Reset(w)
	zw.Write([]byte(r.FormValue("d"))) // @pool
}

func Phi(w http.ResponseWriter, r *http.Request) {
	var out io.Writer = w
	if r.FormValue("z") != "" {
		out = gzip.NewWriter(w)
	}
	out.Write([]byte(r.FormValue("e"))) // @phi
}

func render(w io.Writer, s string) {
	w.Write([]byte(s)) // @render
}

func RenderBare(w http.ResponseWriter, r *http.Request) {
	render(w, r.FormValue("f")) // @callbare
}

func RenderWrapped(w http.ResponseWriter, r *http.Request) {
	render(gzip.NewWriter(w), r.FormValue("g")) // @callwrapped
}

func JSON(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	g := gzip.NewWriter(w)
	g.Write([]byte(r.FormValue("n"))) // @json
}

func Silent(w http.ResponseWriter, r *http.Request) {
	var b bytes.Buffer
	b.Write([]byte(r.FormValue("h"))) // @s1
	var sb strings.Builder
	sb.WriteString(r.FormValue("i")) // @s2
	f, _ := os.Create("x")
	f.Write([]byte(r.FormValue("j"))) // @s3
	h := sha256.New()
	h.Write([]byte(r.FormValue("k"))) // @s4
	var iw io.Writer = &b
	iw.Write([]byte(r.FormValue("l"))) // @s5
	var sw io.Writer = f
	io.Copy(sw, strings.NewReader(r.FormValue("m"))) // @s6
}
`

func a2Flows(l *loaded) map[string]string {
	out := map[string]string{}
	for _, f := range Emit(l.r, l.res, l.tb) {
		if f.Class != "xss_write" || !strings.HasPrefix(f.Sink.File, "cases/a2wrap/") {
			continue
		}
		for name, at := range l.marker["a2wrap"] {
			if at == f.Sink.File+":"+fmt.Sprint(f.Sink.Line) {
				v := "firm"
				if f.ViaUnknown {
					v = "unknown"
				}
				out[name] = v
			}
		}
	}
	return out
}

func TestFixA2WrappedWriters(t *testing.T) {
	files := map[string]string{"go.mod": fixaGoMod, "cases/a2wrap/x.go": a2Src}
	l := buildModule(t, "a2", files, Budget{})
	got := a2Flows(l)
	want := map[string]string{"gz": "firm", "bw": "firm", "wr": "unknown", "pool": "unknown", "phi": "unknown", "render": "unknown"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}
	for k, v := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("%s: unexpected %s flow (a write that cannot reach a response, or a type that is set)", k, v)
		}
	}
}
