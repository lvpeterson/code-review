// Package facts declares the fact schema (v1) shared with the Python side.
// The json tags are the schema; unknown is always an explicit null, never an
// absent field.
package facts

// SchemaVersion is the fact schema version this helper emits.
const SchemaVersion = 1

// Probe is the one-line document printed by `go-ir probe`.
type Probe struct {
	SchemaVersion int    `json:"schema_version"`
	GoVersion     string `json:"go_version"`
	OK            bool   `json:"ok"`
}

// Document is the top-level fact document.
type Document struct {
	SchemaVersion     int             `json:"schema_version"`
	Producer          string          `json:"producer"`
	GoVersion         *string         `json:"go_version"`
	Modules           []Module        `json:"modules"`
	UnresolvedModules []string        `json:"unresolved_modules"`
	Diagnostics       []string        `json:"diagnostics"`
	Functions         []Function      `json:"functions"`
	Routers           []Router        `json:"routers"`
	Routes            []Route         `json:"routes"`
	MiddlewareUses    []MiddlewareUse `json:"middleware_uses"`
	RootWrappers      []RootWrapper   `json:"root_wrappers"`
	Notes             []string        `json:"notes"`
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
