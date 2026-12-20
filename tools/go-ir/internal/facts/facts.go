// Package facts declares the fact schema (v4) shared with the Python side.
// The json tags are the schema; unknown is always an explicit null, never an
// absent field.
package facts

// SchemaVersion is the fact schema version this helper emits.
const SchemaVersion = 4

// Probe is the one-line document printed by `go-ir probe`.
type Probe struct {
	SchemaVersion int    `json:"schema_version"`
	GoVersion     string `json:"go_version"`
	OK            bool   `json:"ok"`
}

// Document is the top-level fact document.
type Document struct {
	SchemaVersion     int               `json:"schema_version"`
	Producer          string            `json:"producer"`
	GoVersion         *string           `json:"go_version"`
	Modules           []Module          `json:"modules"`
	UnresolvedModules []string          `json:"unresolved_modules"`
	Diagnostics       []string          `json:"diagnostics"`
	Functions         []Function        `json:"functions"`
	Routers           []Router          `json:"routers"`
	Routes            []Route           `json:"routes"`
	MiddlewareUses    []MiddlewareUse   `json:"middleware_uses"`
	RootWrappers      []RootWrapper     `json:"root_wrappers"`
	Notes             []string          `json:"notes"`
	Flows             []Flow            `json:"flows"`
	Structs           []Struct          `json:"structs"`
	Responses         []Response        `json:"responses"`
	LimitedFunctions  []LimitedFunction `json:"limited_functions"`
	Calls             []Call            `json:"calls"`
	Composites        []Composite       `json:"composites"`
	Compares          []Compare         `json:"compares"`
	Assigns           []Assign          `json:"assigns"`
}

// Normalize replaces every nil slice in the document, nested ones included,
// with an empty one, so that the JSON never holds a null where the schema
// requires an array.
func (d *Document) Normalize() {
	d.Modules = orEmpty(d.Modules)
	for i := range d.Modules {
		d.Modules[i].Requires = orEmpty(d.Modules[i].Requires)
	}
	d.UnresolvedModules = orEmpty(d.UnresolvedModules)
	d.Diagnostics = orEmpty(d.Diagnostics)
	d.Functions = orEmpty(d.Functions)
	d.Routers = orEmpty(d.Routers)
	for i := range d.Routers {
		d.Routers[i].Middleware = orEmpty(d.Routers[i].Middleware)
	}
	d.Routes = orEmpty(d.Routes)
	for i := range d.Routes {
		d.Routes[i].Middleware = orEmpty(d.Routes[i].Middleware)
		d.Routes[i].ExtraParams = orEmpty(d.Routes[i].ExtraParams)
	}
	d.MiddlewareUses = orEmpty(d.MiddlewareUses)
	d.RootWrappers = orEmpty(d.RootWrappers)
	for i := range d.RootWrappers {
		d.RootWrappers[i].Middleware = orEmpty(d.RootWrappers[i].Middleware)
	}
	d.Notes = orEmpty(d.Notes)
	d.Flows = orEmpty(d.Flows)
	for i := range d.Flows {
		d.Flows[i].Hops = orEmpty(d.Flows[i].Hops)
	}
	d.Structs = orEmpty(d.Structs)
	for i := range d.Structs {
		d.Structs[i].Fields = orEmpty(d.Structs[i].Fields)
	}
	d.Responses = orEmpty(d.Responses)
	d.LimitedFunctions = orEmpty(d.LimitedFunctions)
	d.Calls = orEmpty(d.Calls)
	for i := range d.Calls {
		d.Calls[i].Args = orEmpty(d.Calls[i].Args)
		d.Calls[i].AssignedTo = orEmpty(d.Calls[i].AssignedTo)
		for j := range d.Calls[i].Args {
			d.Calls[i].Args[j].normalize()
		}
	}
	d.Composites = orEmpty(d.Composites)
	for i := range d.Composites {
		if d.Composites[i].Fields == nil {
			d.Composites[i].Fields = map[string]Value{}
		}
		for k, v := range d.Composites[i].Fields {
			v.normalize()
			d.Composites[i].Fields[k] = v
		}
	}
	d.Compares = orEmpty(d.Compares)
	for i := range d.Compares {
		d.Compares[i].Left.normalize()
		d.Compares[i].Right.normalize()
	}
	d.Assigns = orEmpty(d.Assigns)
	for i := range d.Assigns {
		d.Assigns[i].Value.normalize()
	}
}

func (v *Value) normalize() {
	v.Items = orEmpty(v.Items)
	v.Names = orEmpty(v.Names)
	for i := range v.Items {
		v.Items[i].normalize()
	}
}

func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// Module describes one Go module found under the scan root.
type Module struct {
	Dir       string      `json:"dir"`
	Path      string      `json:"path"`
	Go        string      `json:"go"`
	Toolchain *string     `json:"toolchain"`
	Requires  [][2]string `json:"requires"`
	Producer  string      `json:"producer"`
}

// Function is a function or method declaration.
type Function struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Receiver  *string `json:"receiver"`
	File      string  `json:"file"`
	StartLine int     `json:"start_line"`
	EndLine   int     `json:"end_line"`
	Body      string  `json:"body"`
}

// MiddlewareRef is a reference to a middleware at an attachment point.
type MiddlewareRef struct {
	Name             string  `json:"name"`
	Function         *string `json:"function"`
	ImportPath       *string `json:"import_path"`
	Symbol           *string `json:"symbol"`
	Resolution       string  `json:"resolution"`
	Behaviour        *string `json:"behaviour"`
	ReadsCredentials bool    `json:"reads_credentials"`
	FailOpen         *bool   `json:"fail_open"` // GO-ERR-004: true proven, false denies or never_denies, null otherwise
	Reason           *string `json:"reason"`
	File             string  `json:"file"`
	Line             int     `json:"line"`
}

// Router is a mux, engine, group, subrouter, app or gRPC server.
type Router struct {
	ID         string          `json:"id"`
	Framework  string          `json:"framework"`
	Kind       string          `json:"kind"`
	Parent     *string         `json:"parent"`
	Prefix     string          `json:"prefix"`
	Middleware []MiddlewareRef `json:"middleware"`
	Complete   bool            `json:"complete"`
	Seq        *int            `json:"seq"`
	File       string          `json:"file"`
	Line       int             `json:"line"`
	Resolution string          `json:"resolution"`
}

// Route is one registered route.
type Route struct {
	Router       *string         `json:"router"`
	Framework    string          `json:"framework"`
	Methods      []string        `json:"methods"`
	Path         string          `json:"path"`
	Handler      *string         `json:"handler"`
	HandlerName  string          `json:"handler_name"`
	Middleware   []MiddlewareRef `json:"middleware"`
	Seq          *int            `json:"seq"`
	File         string          `json:"file"`
	Line         int             `json:"line"`
	Resolution   string          `json:"resolution"`
	Snippet      string          `json:"snippet"`
	HandlerAuth  string          `json:"handler_auth"`
	ResponseKind *string         `json:"response_kind"`
	ExtraParams  []string        `json:"extra_params"`
}

// MiddlewareUse is a Use/pre call attaching middleware to a router.
type MiddlewareUse struct {
	Router      string        `json:"router"`
	Kind        string        `json:"kind"`
	Prefix      string        `json:"prefix"`
	Middleware  MiddlewareRef `json:"middleware"`
	Seq         *int          `json:"seq"`
	Conditional bool          `json:"conditional"`
	File        string        `json:"file"`
	Line        int           `json:"line"`
}

// RootWrapper wraps a whole mux or gRPC server (outermost first).
type RootWrapper struct {
	Router      string          `json:"router"`
	Middleware  []MiddlewareRef `json:"middleware"`
	Conditional bool            `json:"conditional"`
	File        string          `json:"file"`
	Line        int             `json:"line"`
}

// Hop is one step of a flow between its source and its sink.
type Hop struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Note string `json:"note"`
}

// FlowSource is where tainted data enters. Kind is request, outbound or
// unproven; Name is a constant parameter or header key.
type FlowSource struct {
	Kind        string  `json:"kind"`
	Name        *string `json:"name"`
	API         string  `json:"api"`
	File        string  `json:"file"`
	Line        int     `json:"line"`
	Function    *string `json:"function"`
	ClosureLine *int    `json:"closure_line"`
}

// FlowSink is the call that receives the data. Arg is the argument index.
type FlowSink struct {
	Arg         *int    `json:"arg"`
	API         string  `json:"api"`
	File        string  `json:"file"`
	Line        int     `json:"line"`
	Function    *string `json:"function"`
	ClosureLine *int    `json:"closure_line"`
}

// Flow is one source-to-sink path of a class (sql, command, ...).
type Flow struct {
	Class      string     `json:"class"`
	Source     FlowSource `json:"source"`
	Sink       FlowSink   `json:"sink"`
	Hops       []Hop      `json:"hops"`
	Resolution string     `json:"resolution"`
	ViaUnknown bool       `json:"via_unknown"`
	Detail     *string    `json:"detail"`
	Identity   *string    `json:"identity"`
	Type       *string    `json:"type"`
	// Entries: for an object_id flow whose identity is none, the functions that can start the flow (the one that
	// holds the flow and, over module callers, those above it). Absent when not fully known.
	Entries []FlowEntry `json:"entries,omitempty"`
}

// FlowEntry is a function that can start an object_id flow: Called is false when no function of the module
// calls it (a handler registered with a router, a callback, an entry point).
type FlowEntry struct {
	Function string `json:"function"`
	Called   bool   `json:"called"`
}

// StructField is one field of a struct fact.
type StructField struct {
	Name          string  `json:"name"`
	JSON          *string `json:"json"`
	JSONHidden    bool    `json:"json_hidden"`
	BindingHidden bool    `json:"binding_hidden"`
	TypeRef       *string `json:"type_ref"`
	Embedded      bool    `json:"embedded"`
}

// Struct is a declared struct type, ID `<pkg>.<Name>`.
type Struct struct {
	ID         string        `json:"id"`
	Name       string        `json:"name"`
	File       string        `json:"file"`
	Line       int           `json:"line"`
	Persisted  bool          `json:"persisted"`
	Resolution string        `json:"resolution"`
	Fields     []StructField `json:"fields"`
}

// Response is a call that writes a struct value to the client.
type Response struct {
	API         string  `json:"api"`
	File        string  `json:"file"`
	Line        int     `json:"line"`
	Function    *string `json:"function"`
	ClosureLine *int    `json:"closure_line"`
	Type        *string `json:"type"` // null: the value written could not be named
	Resolution  string  `json:"resolution"`
}

// LimitedFunction is a function whose taint analysis is incomplete.
type LimitedFunction struct {
	Function  string `json:"function"`
	File      string `json:"file"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	Reason    string `json:"reason"`
}

// Value is an expression: a constant, a composite literal, a function literal,
// nil or anything else. Const is a JSON string, number, bool or null.
type Value struct {
	Kind      string    `json:"kind"` // const | composite | func | nil | other
	Text      string    `json:"text"`
	Const     any       `json:"const"`
	Items     []Value   `json:"items"`
	Names     []string  `json:"names"`
	Type      *string   `json:"type"`
	ErrorText bool      `json:"error_text"`
	Returns   *[]string `json:"returns"` // null when any return is not constant
	Span      *[2]int   `json:"span"`
}

// Call is a call that matches a watch.calls row.
type Call struct {
	Pkg          *string  `json:"pkg"`
	Recv         *string  `json:"recv"`
	Name         string   `json:"name"`
	Args         []Value  `json:"args"`
	AssignedTo   []string `json:"assigned_to"`
	ErrorIgnored bool     `json:"error_ignored"`
	InGo         bool     `json:"in_go"`
	Deferred     bool     `json:"deferred"`
	File         string   `json:"file"`
	Line         int      `json:"line"`
	Function     *string  `json:"function"`
	ClosureLine  *int     `json:"closure_line"`
	Resolution   string   `json:"resolution"`
}

// Composite is a composite literal of a watched type, or one field assignment
// (Origin "assign") to a value of a watched type.
type Composite struct {
	Pkg         *string          `json:"pkg"`
	TypeName    string           `json:"type_name"`
	Origin      string           `json:"origin"` // literal | assign
	Var         *string          `json:"var"`
	Fields      map[string]Value `json:"fields"`
	File        string           `json:"file"`
	Line        int              `json:"line"`
	Function    *string          `json:"function"`
	ClosureLine *int             `json:"closure_line"`
	Resolution  string           `json:"resolution"`
}

// Compare is an == or != with a secret-like name on one side.
type Compare struct {
	Op          string  `json:"op"`
	Left        Value   `json:"left"`
	Right       Value   `json:"right"`
	File        string  `json:"file"`
	Line        int     `json:"line"`
	Function    *string `json:"function"`
	ClosureLine *int    `json:"closure_line"`
	Resolution  string  `json:"resolution"`
}

// Assign is a constant string stored under a secret-like name.
type Assign struct {
	Target      string  `json:"target"`
	Scope       string  `json:"scope"` // package | local | field
	Value       Value   `json:"value"`
	File        string  `json:"file"`
	Line        int     `json:"line"`
	Function    *string `json:"function"`
	ClosureLine *int    `json:"closure_line"`
	Resolution  string  `json:"resolution"`
}
