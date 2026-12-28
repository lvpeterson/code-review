package tables

// IsAuthLookup reports whether pkg.recv.name is a token parse or session lookup: an identity row that
// needs a success check (verified_by), or a row of the auth_lookups block. recv is the type that declares
// the method, without "*", and "" for a function. A call whose package is unknown matches nothing.
func (t *Tables) IsAuthLookup(pkg, recv, name string) bool {
	if pkg == "" {
		return false
	}
	for _, r := range t.Taint.MatchAll("identity", pkg, recv, name) {
		if r.VerifiedBy != "" {
			return true
		}
	}
	cands := PkgCandidates(pkg)
	for _, r := range t.AuthLookups {
		if r.Name != name || (r.Recv != nil) != (recv != "") || (r.Recv != nil && *r.Recv != recv) {
			continue
		}
		for _, c := range cands {
			if c == r.Pkg {
				return true
			}
		}
	}
	return false
}
