package taint

import (
	"strings"
	"unicode"
)

// IsIDName reports whether a name contains the whole word id, ids, uid, uuid or guid (words split at an
// underscore, a hyphen or a lower-to-upper camel boundary, as in checks/idor.py).
func IsIDName(name string) bool {
	var words []string
	var cur []rune
	rs := []rune(name)
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for i, r := range rs {
		if r == '_' || r == '-' {
			flush()
			continue
		}
		if i > 0 && unicode.IsUpper(r) && (unicode.IsLower(rs[i-1]) || unicode.IsDigit(rs[i-1])) {
			flush()
		}
		cur = append(cur, r)
	}
	flush()
	for _, w := range words {
		switch w {
		case "id", "ids", "uid", "uuid", "guid":
			return true
		}
	}
	return false
}
