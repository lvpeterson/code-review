// Declaration-only stand-in for go.mongodb.org/mongo-driver/bson/primitive, written from its public API.
// Bodies panic. Used only when the real package is absent.
package primitive

type E struct {
	Key   string
	Value interface{}
}

type D []E

type M map[string]interface{}

type A []interface{}

type ObjectID [12]byte

func NewObjectID() ObjectID                      { panic("stub") }
func ObjectIDFromHex(s string) (ObjectID, error) { panic("stub") }
func (id ObjectID) Hex() string                  { panic("stub") }
func (id ObjectID) IsZero() bool                 { panic("stub") }
func (id ObjectID) String() string               { panic("stub") }

type DateTime int64

type Regex struct {
	Pattern string
	Options string
}
