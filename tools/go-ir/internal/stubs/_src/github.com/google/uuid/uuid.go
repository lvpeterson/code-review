// Declaration-only stand-in for github.com/google/uuid, written from its
// public API. Bodies panic. Used only when the real package is absent.
package uuid

type UUID [16]byte

var Nil UUID

func New() UUID                         { panic("stub") }
func NewString() string                 { panic("stub") }
func NewRandom() (UUID, error)          { panic("stub") }
func Must(uuid UUID, err error) UUID    { panic("stub") }
func Parse(s string) (UUID, error)      { panic("stub") }
func ParseBytes(b []byte) (UUID, error) { panic("stub") }
func MustParse(s string) UUID           { panic("stub") }
func FromBytes(b []byte) (UUID, error)  { panic("stub") }

func (uuid UUID) String() string   { panic("stub") }
func (uuid UUID) URN() string      { panic("stub") }
func (uuid UUID) Version() Version { panic("stub") }

type Version byte
