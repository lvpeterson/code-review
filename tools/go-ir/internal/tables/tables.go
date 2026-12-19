// Package tables reads the data-only framework and middleware catalog
// (languages/go/data/go_tables.json) shared with the Python side. The Go types
// mirror the JSON; unknown keys such as "$comment" are tolerated.
package tables

import (
	"encoding/json"
	"fmt"
	"os"
)

// Tables is the whole catalog.
type Tables struct {
	Frameworks         map[string]Framework `json:"frameworks"`
	MiddlewareCatalog  []CatalogEntry       `json:"middleware_catalog"`
	BenignMiddleware   []ImportSymbol       `json:"benign_middleware"`
	AuthNameVocabulary AuthVocabulary       `json:"auth_name_vocabulary"`
	Taint              Taint                `json:"taint"`
	Watch              Watch                `json:"watch"`
	// AuthLookups are the token parses and session lookups that identity rows do not cover (GO-ERR-004).
	AuthLookups []Row `json:"auth_lookups"`
}

// Framework describes how one framework registers routes and middleware.
type Framework struct {
	ImportPaths         []string                `json:"import_paths"`
	PatternEmbedsMethod bool                    `json:"pattern_embeds_method"`
	HandlerPosition     string                  `json:"handler_position"`
	Constructors        map[string]string       `json:"constructors"`
	RouterTypes         []string                `json:"router_types"`
	Verbs               map[string]Verb         `json:"verbs"`
	GroupMethods        map[string]ScopedMethod `json:"group_methods"`
	UseMethods          []string                `json:"use_methods"`
	MountMethods        map[string]ScopedMethod `json:"mount_methods"`
	RouteChainMethods   []string                `json:"route_chain_methods"`
	ServeFunctions      []string                `json:"serve_functions"`
	NextCalls           []NextCall              `json:"next_calls"`
	DenyCalls           []DenyCall              `json:"deny_calls"`
	DenyValues          []DenyValue             `json:"deny_values"`
	InterceptorOptions  map[string]string       `json:"interceptor_options"`
}

// Verb is a route-registering method. Methods is null for "any method";
// PathArg is null for methods that take a handler but no path (NoRoute).
type Verb struct {
	Methods   []string `json:"methods"`
	PathArg   *int     `json:"path_arg"`
	MethodArg *int     `json:"method_arg"`
}

// ScopedMethod is a group or mount method: which argument is the prefix and
// from which argument on the middleware list starts (both may be null).
type ScopedMethod struct {
	PrefixArg      *int   `json:"prefix_arg"`
	MiddlewareFrom *int   `json:"middleware_from"`
	Kind           string `json:"kind"`
}

// NextCall describes how a middleware passes control on, by parameter type.
type NextCall struct {
	ParamType string  `json:"param_type"`
	Form      string  `json:"form"`
	Name      *string `json:"name"`
}

// DenyCall is a call that writes a denial response.
type DenyCall struct {
	Name         string `json:"name"`
	ReceiverKind string `json:"receiver_kind"`
	Receiver     string `json:"receiver"`
	StatusArg    *int   `json:"status_arg"`
	Status       *int   `json:"status"`
	Kind         string `json:"kind"`
	Aborts       bool   `json:"aborts"` // gin: the call stops the handler chain
}

// DenyValue is a returned value that denies (for example a gRPC status error).
type DenyValue struct {
	ReceiverKind string `json:"receiver_kind"`
	Receiver     string `json:"receiver"`
	Name         string `json:"name"`
	Status       int    `json:"status"`
}

// ImportSymbol names one exported symbol of one package.
type ImportSymbol struct {
	ImportPath string `json:"import_path"`
	Symbol     string `json:"symbol"`
}

// CatalogEntry classifies a well-known middleware constructor.
type CatalogEntry struct {
	ImportPath     string  `json:"import_path"`
	Symbol         string  `json:"symbol"`
	Behaviour      string  `json:"behaviour"`
	Note           *string `json:"note"`
	DelegatesToArg *int    `json:"delegates_to_arg"`
	Caveat         *string `json:"caveat"`
}

// AuthVocabulary is the name vocabulary for the by-name auth heuristic.
type AuthVocabulary struct {
	Names       []string `json:"names"`
	Stems       []string `json:"stems"`
	WeakStems   []string `json:"weak_stems"`
	WeakContext []string `json:"weak_context"`
}

// Read parses the catalog at path.
func Read(path string) (*Tables, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read tables: %w", err)
	}
	var t Tables
	if err := json.Unmarshal(data, &t); err != nil {
		return nil, fmt.Errorf("parse tables %s: %w", path, err)
	}
	if t.Frameworks == nil {
		return nil, fmt.Errorf("parse tables %s: no frameworks", path)
	}
	if err := t.Taint.Validate(); err != nil {
		return nil, fmt.Errorf("parse tables %s: %w", path, err)
	}
	t.Taint.buildIndex()
	t.Watch.buildIndex()
	return &t, nil
}
