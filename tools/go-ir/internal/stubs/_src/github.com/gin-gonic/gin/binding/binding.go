// Declaration-only stand-in for github.com/gin-gonic/gin/binding, written from
// its public API. Bodies panic. Used only when the real package is absent.
package binding

import "net/http"

type Binding interface {
	Name() string
	Bind(*http.Request, any) error
}

type BindingBody interface {
	Binding
	BindBody([]byte, any) error
}

type BindingUri interface {
	Name() string
	BindUri(map[string][]string, any) error
}

type StructValidator interface {
	ValidateStruct(any) error
	Engine() any
}

var Validator StructValidator

var (
	JSON          BindingBody
	XML           BindingBody
	Form          Binding
	Query         Binding
	FormPost      Binding
	FormMultipart Binding
	ProtoBuf      BindingBody
	MsgPack       BindingBody
	YAML          BindingBody
	Uri           BindingUri
	Header        Binding
	TOML          BindingBody
	Plain         BindingBody
)

func Default(method, contentType string) Binding { panic("stub") }
