// Package taint is the summary-based taint engine over SSA.
//
// Taint is carried by labels. A label has an origin (a catalog source, an identity row or a parameter of the
// function being summarised), the set of classes it is cleaned for, a via_unknown flag, a resolution flag and a
// chain of hops. Labels sit at access paths inside a value: "" is the whole value (and everything below it),
// "f2/[]" is element of field 2, and a path never has more than three steps (a longer path is cut, so the label
// covers everything below). Dereferencing a pointer does not add a step.
//
// Nothing here is package-level state: every table lives in a per-run world.
package taint

import (
	"sort"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// ClassSet is a set of taint classes, one bit per class of the fact schema.
type ClassSet uint32

const (
	bitPath       ClassSet = 1 << 9
	bitRedirect   ClassSet = 1 << 10
	bitObjectID   ClassSet = 1 << 14
	bitModelWrite ClassSet = 1 << 15
	allClasses    ClassSet = 1<<16 - 1
	// numericClean is what a constant or a number is clean for: every class except object_id and model_write.
	numericClean = allClasses &^ (bitObjectID | bitModelWrite)

	// Pseudo bits used only inside a guard accumulator: the three checks of a redirect prefix test.
	pseudoSlash      ClassSet = 1 << 16
	pseudoNoDouble   ClassSet = 1 << 17
	pseudoNoBackslsh ClassSet = 1 << 18
	pseudoAll                 = pseudoSlash | pseudoNoDouble | pseudoNoBackslsh
)

func classBit(name string) ClassSet {
	switch name {
	case "sql":
		return 1 << 0
	case "command":
		return 1 << 1
	case "nosql":
		return 1 << 2
	case "ldap":
		return 1 << 3
	case "template":
		return 1 << 4
	case "xss_html":
		return 1 << 5
	case "xss_context":
		return 1 << 6
	case "xss_text_template":
		return 1 << 7
	case "xss_write":
		return 1 << 8
	case "path":
		return bitPath
	case "redirect":
		return bitRedirect
	case "ssrf":
		return 1 << 11
	case "log":
		return 1 << 12
	case "deser":
		return 1 << 13
	case "object_id":
		return bitObjectID
	case "model_write":
		return bitModelWrite
	}
	return 0
}

func classesOf(names []string) ClassSet {
	var s ClassSet
	for _, n := range names {
		s |= classBit(n)
	}
	return s
}

// ---- access paths ----

const maxDepth = 3

// trunc cuts a path to at most maxDepth steps.
func trunc(p string) string {
	n := 0
	for i := 0; i < len(p); i++ {
		if p[i] == '/' {
			n++
			if n == maxDepth {
				return p[:i]
			}
		}
	}
	return p
}

func joinPath(a, b string) string {
	switch {
	case a == "":
		return trunc(b)
	case b == "":
		return trunc(a)
	}
	return trunc(a + "/" + b)
}

// pathUnder reports whether p is q or lies below it.
func pathUnder(p, q string) bool {
	return q == "" || p == q || strings.HasPrefix(p, q+"/")
}

// relTo returns p relative to q; p must be under q.
func relTo(p, q string) string {
	switch {
	case q == "":
		return p
	case p == q:
		return ""
	}
	return p[len(q)+1:]
}

// ---- origins and labels ----

// OriginKind says what a label stands for.
type OriginKind int

const (
	// OriginSource is a catalog source (request or outbound data).
	OriginSource OriginKind = iota
	// OriginIdentity is a catalog identity row (an authenticated principal or claim).
	OriginIdentity
	// OriginParam is a parameter or free variable of the function being summarised.
	OriginParam
)

// Origin is where tainted data comes from. Origins are interned per run: compare them by pointer.
type Origin struct {
	Kind OriginKind

	// Sources and identity rows.
	SourceKind  string // "request" or "outbound" (sources only)
	API         string
	Name        *string // constant parameter or header key, when known
	File        string
	Line        int
	Col         int
	Function    *string
	ClosureLine *int
	VerifiedBy  string // identity rows: "err_or_valid" or ""

	// Sources and identity rows: the call that creates the label (its Parent is the function that reads it).
	// ObjectID is true for a catalog source marked as a path-parameter read; Bind for a source that fills the
	// pointee of an argument (a bind call). Yields is the row's yields value.
	At       ssa.Instruction
	ObjectID bool
	Bind     bool

	// Parameters: the function, the parameter index (free variables come after the parameters) and the
	// path below the parameter this origin stands for.
	Fn    *ssa.Function
	Index int
	Sub   string
	// root is the origin of the whole parameter (Sub ""); it is the origin itself when Sub is "".
	root *Origin

	key string
}

type hop struct {
	file string
	line int
	note string
	prev *hop
	n    int
}

func (h *hop) length() int {
	if h == nil {
		return 0
	}
	return h.n
}

const maxHops = 20

// push adds a hop to a chain. Repeating the last hop is skipped, and a chain keeps its first maxHops hops.
func push(h *hop, file string, line int, note string) *hop {
	if h != nil && h.file == file && h.line == line && h.note == note {
		return h
	}
	if h.length() >= maxHops {
		return h
	}
	return &hop{file: file, line: line, note: note, prev: h, n: h.length() + 1}
}

// forward lists a chain oldest first.
func (h *hop) forward() []*hop {
	out := make([]*hop, h.length())
	for x := h; x != nil; x = x.prev {
		out[x.n-1] = x
	}
	return out
}

// Label is one piece of taint. Labels are immutable once made.
type Label struct {
	Origin *Origin
	// Path is where in its value the label sits (set on the labels Values.Labels returns).
	Path string
	// Cleaned is the set of classes the label is no longer dangerous for.
	Cleaned    ClassSet
	ViaUnknown bool
	// Stub is true when the label depends on a bundled stub symbol (resolution "name").
	Stub bool

	// soft is the part of Cleaned that only comes from the value having an integer type (a byte or rune
	// converted to an int, say). It is undone when the value is turned back into text, a byte or a rune, so
	// rebuilt data keeps its taint. drop (parameter labels only) says that the function undoes soft cleaning
	// on the way to where the label is used, so a caller's soft cleaning must not count there.
	soft ClassSet
	drop ClassSet
	// unclean (parameter labels only) is the set of classes whose cleaning the function undoes (an unescape).
	unclean ClassSet
	// spread (parameter labels only) says the data may be anywhere below the label's path, not only at the same
	// place as in the parameter, so reading a part of the value must not narrow the label to a part of the
	// parameter. Widened labels (see LabelSet.Add) and what a call makes of them are spread.
	spread bool
	hops   *hop
}

type lkey struct {
	o          *Origin
	c          ClassSet
	soft, drop ClassSet
	unc        ClassSet
	flags      uint8
}

func keyOf(l *Label) lkey {
	var f uint8
	if l.ViaUnknown {
		f |= 1
	}
	if l.Stub {
		f |= 2
	}
	if l.spread {
		f |= 4
	}
	return lkey{l.Origin, l.Cleaned, l.soft, l.drop, l.unclean, f}
}

func lkeyLess(a, b lkey) bool {
	if a.o.key != b.o.key {
		return a.o.key < b.o.key
	}
	if a.c != b.c {
		return a.c < b.c
	}
	if a.soft != b.soft {
		return a.soft < b.soft
	}
	if a.drop != b.drop {
		return a.drop < b.drop
	}
	if a.unc != b.unc {
		return a.unc < b.unc
	}
	return a.flags < b.flags
}

// withCleaned returns the label cleaned for more classes.
func (l *Label) withCleaned(c ClassSet) *Label {
	if l.Cleaned|c == l.Cleaned && l.soft&c == 0 {
		return l
	}
	n := *l
	n.Cleaned |= c
	n.soft &^= c
	n.unclean &^= c
	return &n
}

// withUncleaned removes the cleaning for the classes: the function turns escaped data back into raw data.
func (l *Label) withUncleaned(c ClassSet) *Label {
	if l.Cleaned&c == 0 && (l.Origin.Kind != OriginParam || l.unclean&c == c) {
		return l
	}
	n := *l
	n.Cleaned &^= c
	n.soft &^= c
	if l.Origin.Kind == OriginParam {
		n.unclean |= c
	}
	return &n
}

// withSoft cleans the label for the classes of an integer-typed value. Classes that are already cleaned stay
// as they are.
func (l *Label) withSoft(c ClassSet) *Label {
	c &^= l.Cleaned
	if c == 0 {
		return l
	}
	n := *l
	n.Cleaned |= c
	n.soft |= c
	n.drop &^= c
	return &n
}

// restored undoes the soft cleaning of a label that is turned back into text, a byte or a rune.
func (l *Label) restored() *Label {
	needDrop := l.Origin.Kind == OriginParam && l.drop&numericClean != numericClean
	if l.soft == 0 && !needDrop {
		return l
	}
	n := *l
	n.Cleaned &^= l.soft
	n.soft = 0
	if l.Origin.Kind == OriginParam {
		n.drop |= numericClean
	}
	return &n
}

func (l *Label) withFlags(unknown, stub bool) *Label {
	if (!unknown || l.ViaUnknown) && (!stub || l.Stub) {
		return l
	}
	n := *l
	n.ViaUnknown = n.ViaUnknown || unknown
	n.Stub = n.Stub || stub
	return &n
}

// maxParamLabels is how many parameter labels one label set may hold before its biggest parameter is widened.
const maxParamLabels = 512

// paramID names a parameter (or free variable) of a function.
type paramID struct {
	fn  *ssa.Function
	idx int
}

type slot struct {
	path string
	k    lkey
	l    *Label
}

// LabelSet holds labels by access path, one label per (origin, cleaned set, flags) at each path. The shortest
// hop chain wins.
//
// Widening bounds the size. A set that holds more than maxParamLabels parameter labels gives up the detail of
// its biggest parameter: every label of that parameter is replaced by one label for the whole parameter at the
// whole value, cleaned for nothing, via_unknown and spread. That label stands for every outcome of the labels
// it replaced: where they reach a sink it reaches it too (nothing is cleaned), what a caller passes in is
// found whatever part of the parameter was meant (the whole parameter), it sits at the root and covers every
// path, and narrowing is switched off (spread). The only thing given up is certainty: the result is REVIEW
// (via_unknown), never a missing flow. Later labels of a widened parameter are absorbed by it.
//
// Dominance between labels of one slot (a label that is at least as bad as another for every caller) is not
// used. On the worst real sets, cleaned, soft, drop, unclean and the flags took one or two values; what
// multiplied was the part of the parameter (Sub) times the path, and two such labels only stand for the same
// data when both are moved by the same extra steps, which was 11 percent of that set.
type LabelSet struct {
	m map[string]map[lkey]*Label
	// ord is the sorted view that each uses; nil when it is stale.
	ord    []slot
	nparam int
	wide   map[paramID]bool
}

func pid(l *Label) paramID { return paramID{l.Origin.Fn, l.Origin.Index} }

// isWidened says the label is the label that widening makes (and a merge may bring in).
func (l *Label) isWidened(path string) bool {
	return l.Origin.Kind == OriginParam && l.spread && l.ViaUnknown && path == "" && l.Origin.Sub == "" &&
		l.Cleaned == 0 && l.soft == 0 && l.drop == 0 && l.unclean == 0
}

// Add inserts a label at a path (cut to three steps) and reports whether the set changed.
func (s *LabelSet) Add(path string, l *Label) bool {
	path = trunc(path)
	param := l.Origin.Kind == OriginParam
	if param {
		id := pid(l)
		if s.wide[id] {
			return false
		}
		if l.isWidened(path) {
			s.widenParam(id, l)
			return true
		}
	}
	if s.m == nil {
		s.m = map[string]map[lkey]*Label{}
	}
	b := s.m[path]
	if b == nil {
		b = map[lkey]*Label{}
		s.m[path] = b
	}
	k := keyOf(l)
	old, ok := b[k]
	if !ok {
		b[k] = l
		s.ord = nil
		if param {
			s.nparam++
			if s.nparam > maxParamLabels {
				s.widenBiggest()
			}
		}
		return true
	}
	if l.hops.length() < old.hops.length() {
		b[k] = l
		s.ord = nil
		return true
	}
	return false
}

// widenBiggest widens the parameter with the most labels, and again until the set is at half the limit.
func (s *LabelSet) widenBiggest() {
	for s.nparam > maxParamLabels/2 {
		count := map[paramID]int{}
		for _, b := range s.m {
			for _, l := range b {
				if l.Origin.Kind == OriginParam {
					count[pid(l)]++
				}
			}
		}
		var best paramID
		n := 0
		for id, c := range count {
			if s.wide[id] {
				continue // already one label
			}
			if c > n || (c == n && paramIDLess(id, best)) {
				best, n = id, c
			}
		}
		if n == 0 {
			return
		}
		s.widenParam(best, nil)
	}
}

func paramIDLess(a, b paramID) bool {
	if a.idx != b.idx {
		return a.idx < b.idx
	}
	return a.fn.String() < b.fn.String()
}

// widenParam replaces every label of a parameter by the widened label. given is the widened label when the
// caller already has one (a merge); it is made from the labels it replaces otherwise.
func (s *LabelSet) widenParam(id paramID, given *Label) {
	var root *Origin
	var hops *hop
	stub := false
	have := false
	for _, e := range s.sorted() {
		l := e.l
		if l.Origin.Kind != OriginParam || pid(l) != id {
			continue
		}
		root = l.Origin.root
		stub = stub || l.Stub
		if !have || l.hops.length() < hops.length() {
			hops, have = l.hops, true
		}
		delete(s.m[e.path], e.k)
		if len(s.m[e.path]) == 0 {
			delete(s.m, e.path)
		}
		s.nparam--
	}
	w := given
	if w == nil {
		w = &Label{Origin: root, ViaUnknown: true, Stub: stub, spread: true, hops: hops}
	}
	if s.wide == nil {
		s.wide = map[paramID]bool{}
	}
	s.wide[id] = true
	if s.m == nil {
		s.m = map[string]map[lkey]*Label{}
	}
	b := s.m[""]
	if b == nil {
		b = map[lkey]*Label{}
		s.m[""] = b
	}
	b[keyOf(w)] = w
	s.nparam++
	s.ord = nil
}

func (s *LabelSet) empty() bool { return s == nil || len(s.m) == 0 }

func (s *LabelSet) size() int {
	n := 0
	if s != nil {
		for _, b := range s.m {
			n += len(b)
		}
	}
	return n
}

// sorted returns the labels in a fixed order: by path, then origin, cleaned set and flags. The order is kept
// until the set changes.
func (s *LabelSet) sorted() []slot {
	if s.ord != nil || len(s.m) == 0 {
		return s.ord
	}
	out := make([]slot, 0, s.size())
	for p, b := range s.m {
		for k, l := range b {
			out = append(out, slot{p, k, l})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].path != out[j].path {
			return out[i].path < out[j].path
		}
		return lkeyLess(out[i].k, out[j].k)
	})
	s.ord = out
	return out
}

// each visits the labels in a fixed order: by path, then origin, cleaned set and flags.
func (s *LabelSet) each(f func(path string, l *Label)) {
	if s == nil {
		return
	}
	for _, e := range s.sorted() {
		f(e.path, e.l)
	}
}

// join adds every label of o and reports whether s changed.
func (s *LabelSet) join(o *LabelSet) bool {
	changed := false
	o.each(func(p string, l *Label) {
		if s.Add(p, l) {
			changed = true
		}
	})
	return changed
}

// ---- locations and facts ----

type objKind int

const (
	objAlloc objKind = iota
	objParam
	objGlobal
	objUnknown
)

// Obj is an abstract object: an allocation site, the memory behind a parameter, a package-level variable or
// the catch-all for stores through pointers whose target is unknown.
type Obj struct {
	id     int
	kind   objKind
	param  int
	global *ssa.Global
}

// Loc is a place inside an object.
type Loc struct {
	O    *Obj
	Path string
}

// LocSet is a set of locations.
type LocSet map[Loc]struct{}

func locLess(a, b Loc) bool {
	if a.O.id != b.O.id {
		return a.O.id < b.O.id
	}
	return a.Path < b.Path
}

func (s LocSet) sorted() []Loc {
	out := make([]Loc, 0, len(s))
	for l := range s {
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return locLess(out[i], out[j]) })
	return out
}

// Fact is what the analysis knows about a value (or about the contents of an object): labels at paths, and for
// each path that holds a pointer the locations it may point to.
type Fact struct {
	L LabelSet
	P map[string]LocSet
}

func (f *Fact) addPtr(path string, loc Loc) bool {
	path = trunc(path)
	if f.P == nil {
		f.P = map[string]LocSet{}
	}
	s := f.P[path]
	if s == nil {
		s = LocSet{}
		f.P[path] = s
	}
	if _, ok := s[loc]; ok {
		return false
	}
	s[loc] = struct{}{}
	return true
}

func (f *Fact) ptrPaths() []string {
	out := make([]string, 0, len(f.P))
	for p := range f.P {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// join adds everything in o and reports whether f changed.
func (f *Fact) join(o *Fact) bool {
	if o == nil {
		return false
	}
	changed := f.L.join(&o.L)
	for _, p := range o.ptrPaths() {
		for _, loc := range o.P[p].sorted() {
			if f.addPtr(p, loc) {
				changed = true
			}
		}
	}
	return changed
}

func (f *Fact) empty() bool { return f == nil || (f.L.empty() && len(f.P) == 0) }

// cleaned returns a copy whose labels are cleaned for more classes.
func (f *Fact) cleaned(c ClassSet) *Fact {
	if f.empty() || c == 0 {
		return f
	}
	out := &Fact{P: f.P}
	f.L.each(func(p string, l *Label) { out.L.Add(p, l.withCleaned(c)) })
	return out
}

// cleanedSoft returns a copy whose labels are cleaned for the classes of an integer-typed value, softly.
func (f *Fact) cleanedSoft(c ClassSet) *Fact {
	if f.empty() || c == 0 {
		return f
	}
	out := &Fact{P: f.P}
	f.L.each(func(p string, l *Label) { out.L.Add(p, l.withSoft(c)) })
	return out
}

// restored returns a copy whose labels have lost their soft cleaning.
func (f *Fact) restored() *Fact {
	if f.empty() {
		return f
	}
	out := &Fact{P: f.P}
	f.L.each(func(p string, l *Label) { out.L.Add(p, l.restored()) })
	return out
}

// uncleaned returns a copy whose labels have lost their cleaning for the classes.
func (f *Fact) uncleaned(c ClassSet) *Fact {
	if f.empty() || c == 0 {
		return f
	}
	out := &Fact{P: f.P}
	f.L.each(func(p string, l *Label) { out.L.Add(p, l.withUncleaned(c)) })
	return out
}
