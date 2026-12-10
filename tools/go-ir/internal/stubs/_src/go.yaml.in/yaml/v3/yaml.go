// Declaration-only stand-in for go.yaml.in/yaml/v3, written from its public API.
// Bodies panic. Used only when the real package is absent.
package yaml

import "io"

type Kind uint32

type Node struct {
	Kind    Kind
	Tag     string
	Value   string
	Content []*Node
}

func (n *Node) Decode(v interface{}) (err error) { panic("stub") }
func (n *Node) Encode(v interface{}) (err error) { panic("stub") }

type Marshaler interface {
	MarshalYAML() (interface{}, error)
}

type Unmarshaler interface {
	UnmarshalYAML(value *Node) error
}

func Marshal(in interface{}) (out []byte, err error)   { panic("stub") }
func Unmarshal(in []byte, out interface{}) (err error) { panic("stub") }

type Decoder struct{}

func NewDecoder(r io.Reader) *Decoder                 { panic("stub") }
func (dec *Decoder) KnownFields(enable bool)          { panic("stub") }
func (dec *Decoder) Decode(v interface{}) (err error) { panic("stub") }

type Encoder struct{}

func NewEncoder(w io.Writer) *Encoder               { panic("stub") }
func (e *Encoder) Encode(v interface{}) (err error) { panic("stub") }
func (e *Encoder) Close() (err error)               { panic("stub") }
