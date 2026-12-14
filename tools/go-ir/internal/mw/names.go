package mw

import (
	"regexp"
	"strings"
	"sync"

	"github.com/appsec-review/go-ir/internal/tables"
)

var versionRE = regexp.MustCompile(`^v\d+$`)
var dotVersionRE = regexp.MustCompile(`\.v\d+$`)

// defaultName is the package name an import path gets without an alias: the
// last element, or the one before a major-version suffix, without ".vN".
func defaultName(path string) string {
	parts := strings.Split(path, "/")
	name := parts[len(parts)-1]
	if versionRE.MatchString(name) && len(parts) > 1 {
		name = parts[len(parts)-2]
	}
	return dotVersionRE.ReplaceAllString(name, "")
}

func isUp(c byte) bool  { return c >= 'A' && c <= 'Z' }
func isLow(c byte) bool { return c >= 'a' && c <= 'z' }
func isDig(c byte) bool { return c >= '0' && c <= '9' }

// nameTokens splits an identifier or header name into lowercase tokens: runs of
// capitals (an acronym), capitalised or lowercase words, and digit runs. Any
// other character separates tokens. It is `[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+`
// without look-ahead (RE2 has none).
func nameTokens(s string) []string {
	var out []string
	b := []byte(s)
	i := 0
	for i < len(b) {
		c := b[i]
		switch {
		case isUp(c):
			j := i
			for j < len(b) && isUp(b[j]) {
				j++
			}
			matched := false
			for k := j; k > i; k-- {
				if k == len(b) || !isLow(b[k]) {
					out = append(out, strings.ToLower(string(b[i:k])))
					i, matched = k, true
					break
				}
			}
			if matched {
				continue
			}
			// one capital followed by lowercase letters: a capitalised word
			k := i + 1
			for k < len(b) && isLow(b[k]) {
				k++
			}
			out = append(out, strings.ToLower(string(b[i:k])))
			i = k
		case isLow(c):
			k := i
			for k < len(b) && isLow(b[k]) {
				k++
			}
			out = append(out, string(b[i:k]))
			i = k
		case isDig(c):
			k := i
			for k < len(b) && isDig(b[k]) {
				k++
			}
			out = append(out, string(b[i:k]))
			i = k
		default:
			i++
		}
	}
	return out
}

var credTokens = map[string]bool{"authorization": true, "auth": true, "bearer": true, "token": true,
	"jwt": true, "session": true, "sessionid": true, "cookie": true, "apikey": true, "csrf": true}

var credPairs = map[[2]string]bool{{"api", "key"}: true, {"x", "key"}: true, {"access", "key"}: true,
	{"secret", "key"}: true}

// nameIsCred: a header, parameter or cookie name that names a credential, by
// tokens. `X-Auth-Token` yes; `X-Author` and `keyword` no.
func nameIsCred(name string) bool {
	toks := nameTokens(name)
	for i, tk := range toks {
		if credTokens[tk] {
			return true
		}
		if i+1 < len(toks) && credPairs[[2]string{tk, toks[i+1]}] {
			return true
		}
	}
	return false
}

type vocab struct {
	names, stems, weak, weakCtx map[string]bool
}

var (
	vocabMu    sync.Mutex
	vocabCache = map[*tables.Tables]*vocab{}
)

func vocabOf(t *tables.Tables) *vocab {
	vocabMu.Lock()
	defer vocabMu.Unlock()
	if v, ok := vocabCache[t]; ok {
		return v
	}
	set := func(l []string) map[string]bool {
		m := map[string]bool{}
		for _, s := range l {
			m[s] = true
		}
		return m
	}
	a := t.AuthNameVocabulary
	v := &vocab{names: set(a.Names), stems: set(a.Stems), weak: set(a.WeakStems), weakCtx: set(a.WeakContext)}
	vocabCache[t] = v
	return v
}

// looksLikeAuth is the by-name auth heuristic (Python Tables.looks_like_auth).
func looksLikeAuth(t *tables.Tables, name string) bool {
	if name == "" {
		return false
	}
	v := vocabOf(t)
	if v.names[name] {
		return true
	}
	toks := nameTokens(name)
	words := map[string]bool{}
	for i, tk := range toks {
		words[tk] = true
		if i+1 < len(toks) {
			words[tk+toks[i+1]] = true
		}
	}
	for w := range words {
		if v.stems[w] {
			return true
		}
	}
	weak := false
	for w := range words {
		if v.weak[w] {
			weak = true
		}
	}
	if !weak {
		return false
	}
	for _, tk := range toks {
		if v.weakCtx[tk] {
			return true
		}
	}
	return false
}

func pathMatches(importPath, prefix string) bool {
	return importPath == prefix || strings.HasPrefix(importPath, prefix+"/")
}

// hasCatalogEntry reports whether the middleware catalog (or the benign list)
// knows importPath.symbol.
func hasCatalogEntry(t *tables.Tables, importPath, symbol string) bool {
	if importPath == "" || symbol == "" {
		return false
	}
	for _, e := range t.MiddlewareCatalog {
		if e.Symbol == symbol && pathMatches(importPath, e.ImportPath) {
			return true
		}
	}
	for _, e := range t.BenignMiddleware {
		if e.Symbol == symbol && pathMatches(importPath, e.ImportPath) {
			return true
		}
	}
	return false
}
