package tables

import "strings"

// Watch is the catalog of watched calls and types, and the name tokens that mark a credential-like
// identifier. It mirrors the "watch" section of go_tables.json; the Python reader
// (languages/go/tables.py: watch_call, watch_type, is_secret_name) is the reference for the matching.
type Watch struct {
	Calls       []WatchCall `json:"calls"`
	Types       []WatchType `json:"types"`
	SecretNames []string    `json:"secret_names"`

	callByName map[string][]int
	typeByName map[string][]int
	secret     map[string]bool
}

// WatchCall is a function or method whose calls are emitted as call facts.
type WatchCall struct {
	Pkg   string   `json:"pkg"`
	Recv  *string  `json:"recv"`
	Name  string   `json:"name"`
	Rules []string `json:"rules"`
}

// WatchType is a named type whose composite literals and field assignments are emitted.
type WatchType struct {
	Pkg   string   `json:"pkg"`
	Name  string   `json:"name"`
	Rules []string `json:"rules"`
}

func (w *Watch) buildIndex() {
	w.callByName = map[string][]int{}
	for i, r := range w.Calls {
		w.callByName[r.Name] = append(w.callByName[r.Name], i)
	}
	w.typeByName = map[string][]int{}
	for i, r := range w.Types {
		w.typeByName[r.Name] = append(w.typeByName[r.Name], i)
	}
	w.secret = map[string]bool{}
	for _, e := range w.SecretNames {
		if j := strings.Join(NameTokens(e), ""); j != "" {
			w.secret[j] = true
		}
	}
}

// HasCallName reports whether any row names the function: a cheap test before a call is resolved.
func (w *Watch) HasCallName(name string) bool { return len(w.callByName[name]) > 0 }

// HasTypeName reports whether any row names the type.
func (w *Watch) HasTypeName(name string) bool { return len(w.typeByName[name]) > 0 }

// Call returns the row for an API. A row's package matches every major version of the module the way the
// taint rows do (PkgCandidates). recv is "" for a function.
func (w *Watch) Call(pkg, recv, name string) (WatchCall, bool) {
	if pkg == "" {
		return WatchCall{}, false
	}
	cands := PkgCandidates(pkg)
	for _, i := range w.callByName[name] {
		r := w.Calls[i]
		if derefOr(r.Recv) == recv && containsStr(cands, r.Pkg) {
			return r, true
		}
	}
	return WatchCall{}, false
}

// Type returns the row for a named type.
func (w *Watch) Type(pkg, name string) (WatchType, bool) {
	if pkg == "" {
		return WatchType{}, false
	}
	cands := PkgCandidates(pkg)
	for _, i := range w.typeByName[name] {
		if r := w.Types[i]; containsStr(cands, r.Pkg) {
			return r, true
		}
	}
	return WatchType{}, false
}

// IsSecretName is true when a name token, or two adjacent tokens joined, equals a secret_names entry
// (the entry itself taken as joined tokens). API_KEY gives api, key and apikey; passwordless is one
// token and matches nothing.
func (w *Watch) IsSecretName(name string) bool {
	if name == "" || len(w.secret) == 0 {
		return false
	}
	toks := NameTokens(name)
	for i, t := range toks {
		if w.secret[t] || (i+1 < len(toks) && w.secret[t+toks[i+1]]) {
			return true
		}
	}
	return false
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// NameTokens splits an identifier into lower-case tokens exactly as the Python reader does with the
// pattern [A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+ (ASCII only; every other character separates).
func NameTokens(name string) []string {
	var out []string
	isUp := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	isLow := func(c byte) bool { return c >= 'a' && c <= 'z' }
	isDig := func(c byte) bool { return c >= '0' && c <= '9' }
	n := len(name)
	for i := 0; i < n; {
		c := name[i]
		switch {
		case isUp(c):
			j := i
			for j < n && isUp(name[j]) {
				j++
			}
			if j < n && isLow(name[j]) {
				if j-i > 1 { // the last capital starts the next word: HTTPServer is HTTP, Server
					out = append(out, strings.ToLower(name[i:j-1]))
					i = j - 1
					continue
				}
				k := j
				for k < n && isLow(name[k]) {
					k++
				}
				out = append(out, strings.ToLower(name[i:k]))
				i = k
				continue
			}
			out = append(out, strings.ToLower(name[i:j]))
			i = j
		case isLow(c):
			j := i
			for j < n && isLow(name[j]) {
				j++
			}
			out = append(out, name[i:j])
			i = j
		case isDig(c):
			j := i
			for j < n && isDig(name[j]) {
				j++
			}
			out = append(out, name[i:j])
			i = j
		default:
			i++
		}
	}
	return out
}
