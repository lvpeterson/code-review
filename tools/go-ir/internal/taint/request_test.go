package taint

import (
	"sort"
	"strings"
	"testing"
)

// An outgoing request: only its URL and Host decide where it goes. // S marks the sink lines of one case.
const requestSrc = `package outreq

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"database/sql"
)

const fixed = "https://api.example.test/v1"

type payload struct{ Name string }
type api struct {
	client *http.Client
	base   string
}
type l3 struct{ req *http.Request }
type l2 struct{ in *l3 }
type l1 struct{ in *l2 }
type l0 struct{ in *l1 }

var db *sql.DB

func BodyOnly(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	http.DefaultClient.Do(req)
}

func BodyJSON(w http.ResponseWriter, r *http.Request) {
	buf, _ := json.Marshal(payload{Name: r.FormValue("b")})
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, fixed, bytes.NewBuffer(buf))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	(&http.Client{}).Do(req)
}

func BodyProxied(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest(r.Method, fixed, r.Body)
	http.DefaultClient.Do(req)
}

func BodyTransport(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	(&http.Transport{}).RoundTrip(req)
}

func BodyWithContext(w http.ResponseWriter, r *http.Request) {
	ctx := context.WithValue(r.Context(), "k", r.FormValue("k"))
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	req = req.WithContext(ctx)
	http.DefaultClient.Do(req.Clone(ctx))
}

func BodyField(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, nil)
	req.Body = io.NopCloser(strings.NewReader(r.FormValue("b")))
	http.DefaultClient.Do(req)
}

func BodyLiteral(w http.ResponseWriter, r *http.Request) {
	u, _ := url.Parse(fixed)
	http.DefaultClient.Do(&http.Request{Method: r.FormValue("m"), URL: u, Body: io.NopCloser(strings.NewReader(r.FormValue("b")))}) // @lit
}

func (a *api) send(method, path string, body io.Reader) {
	req, err := http.NewRequest(method, a.base+path, body) // @execnew
	if err != nil {
		return
	}
	req.Header.Set("X", "1")
	a.exec(req)
}

func (a *api) exec(req *http.Request) { a.client.Do(req) } // @exec

func BodyWrapped(w http.ResponseWriter, r *http.Request) {
	a := &api{client: http.DefaultClient, base: fixed}
	a.send("POST", "/x", strings.NewReader(r.FormValue("b")))
}

func addHeader(req *http.Request, v string) { req.Header["X-User"] = []string{v} }

func HeaderOnly(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("GET", fixed, nil)
	addHeader(req, r.FormValue("h"))
	http.DefaultClient.Do(req)
}

func URLWrapped(w http.ResponseWriter, r *http.Request) {
	a := &api{client: http.DefaultClient, base: fixed}
	a.send2(r.FormValue("u")) // @uw
}

func (a *api) send2(u string) {
	req, _ := http.NewRequest("GET", u, nil) // @uwnew
	a.exec2(req)
}

func (a *api) exec2(req *http.Request) { a.client.Do(req) } // @uwdo

func URLBoth(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("u") // @both
	req, _ := http.NewRequest("POST", v, strings.NewReader(v)) // @bothnew
	http.DefaultClient.Do(req.WithContext(r.Context())) // @bothdo
}

func HostField(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("GET", fixed, nil)
	req.Host = r.FormValue("h") // @host
	http.DefaultClient.Do(req) // @hostdo
}

func URLField(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("GET", fixed, strings.NewReader(r.FormValue("b")))
	req.URL, _ = url.Parse(r.FormValue("u")) // @ufield
	http.DefaultClient.Do(req) // @ufielddo
}

func HostCallee(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("GET", fixed, strings.NewReader(r.FormValue("b")))
	setHost(req, r.FormValue("h")) // @hc
	http.DefaultClient.Do(req) // @hcdo
}

func setHost(req *http.Request, h string) { req.Host = h }

// the host is written through the URL pointer; the body carries request data too
func URLHost(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	req.URL.Host = r.FormValue("h") // @uh
	http.DefaultClient.Do(req) // @uhdo
}

func URLAlias(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	u := req.URL
	u.Host = r.FormValue("h") // @ua
	http.DefaultClient.Do(req) // @uado
}

func URLShared(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	other := req.WithContext(r.Context())
	req.URL.Host = r.FormValue("h") // @us
	http.DefaultClient.Do(other) // @usdo
}

func RequestAlias(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	other := req
	other.URL.Host = r.FormValue("h") // @ra
	http.DefaultClient.Do(req) // @rado
}

func VarAlias(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	var other *http.Request = req
	other.Host = r.FormValue("h") // @va
	http.DefaultClient.Do(req) // @vado
}

func HostPointer(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	p := &req.Host
	*p = r.FormValue("h") // @hp
	http.DefaultClient.Do(req) // @hpdo
}

func CopyShared(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	other := req.WithContext(r.Context())
	other.URL.Host = r.FormValue("h") // @cs
	http.DefaultClient.Do(req) // @csdo
}

func BodyCopies(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	req = req.WithContext(r.Context())
	http.DefaultClient.Do(req)
	http.DefaultClient.Do(req.WithContext(r.Context()))
}

func RequestKept(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	k := &l3{req: req}
	k.req.URL.Host = r.FormValue("h") // @rk
	http.DefaultClient.Do(req) // @rkdo
}

func QueryEncoded(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	q := req.URL.Query()
	q.Set("q", r.FormValue("q"))
	req.URL.RawQuery = q.Encode()
	http.DefaultClient.Do(req) // @qe
}

// the body is read back and used as the URL of a second request
func BodyBack(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b"))) // @back
	raw, _ := io.ReadAll(req.Body)
	http.Get(string(raw)) // @backget
	db.Query(string(raw)) // @backsql
	next, _ := http.NewRequest("GET", string(raw), nil) // @backnew
	http.DefaultClient.Do(next) // @backdo
}

// the request is four steps below the parameter: the part is cut off the path
func Deep(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b"))) // @deep
	deepSend(&l0{in: &l1{in: &l2{in: &l3{req: req}}}})
}

func deepSend(x *l0) { http.DefaultClient.Do(x.in.in.in.req) } // @deepdo

// a function without a body may do anything with the request
func Dumped(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b"))) // @dump
	httputil.DumpRequestOut(req, true)
	http.DefaultClient.Do(req) // @dumpdo
}
`

func TestOutgoingRequestParts(t *testing.T) {
	l := buildModule(t, "outreq", map[string]string{"go.mod": fix1GoMod, "cases/outreq/x.go": requestSrc}, Budget{})
	m := l.marker["outreq"]
	want := []string{
		flowText("ssrf", m["uw"], m["uwnew"], false, "type"), flowText("ssrf", m["uw"], m["uwdo"], false, "type"),
		flowText("ssrf", m["both"], m["bothnew"], false, "type"), flowText("ssrf", m["both"], m["bothdo"], false, "type"),
		flowText("ssrf", m["host"], m["hostdo"], false, "type"),
		flowText("ssrf", m["uh"], m["uhdo"], false, "type"), flowText("ssrf", m["ua"], m["uado"], false, "type"),
		flowText("ssrf", m["us"], m["usdo"], false, "type"), flowText("ssrf", m["ra"], m["rado"], false, "type"),
		flowText("ssrf", m["rk"], m["rkdo"], false, "type"), flowText("ssrf", m["va"], m["vado"], false, "type"),
		flowText("ssrf", m["hp"], m["hpdo"], false, "type"), flowText("ssrf", m["cs"], m["csdo"], false, "type"),
		flowText("ssrf", m["ufield"], m["ufielddo"], false, "type"),
		flowText("ssrf", m["hc"], m["hcdo"], false, "type"),
		flowText("ssrf", m["back"], m["backget"], false, "type"), flowText("sql", m["back"], m["backsql"], false, "type"),
		flowText("ssrf", m["back"], m["backnew"], false, "type"), flowText("ssrf", m["back"], m["backdo"], false, "type"),
		flowText("ssrf", m["deep"], m["deepdo"], true, "type"),
		flowText("ssrf", m["dump"], m["dumpdo"], true, "type"),
	}
	sort.Strings(want)
	if d := diff(gotKeys(l.res, "cases/outreq/"), want); d != "" {
		t.Errorf("flows:\n%s", strings.TrimSpace(d))
	}
}
