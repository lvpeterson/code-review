// Declaration-only stand-in for go.mongodb.org/mongo-driver/v2/bson, written from its public API.
// Bodies panic. Used only when the real package is absent.
package bson

type D []E

type E struct {
	Key   string
	Value interface{}
}

type M map[string]interface{}

type A []interface{}

type Raw []byte

type ObjectID [12]byte

func NewObjectID() ObjectID                      { panic("stub") }
func ObjectIDFromHex(s string) (ObjectID, error) { panic("stub") }
func (id ObjectID) Hex() string                  { panic("stub") }
func (id ObjectID) IsZero() bool                 { panic("stub") }
func (id ObjectID) String() string               { panic("stub") }

func Marshal(val interface{}) ([]byte, error)                                    { panic("stub") }
func Unmarshal(data []byte, val interface{}) error                               { panic("stub") }
func MarshalExtJSON(val interface{}, canonical, escapeHTML bool) ([]byte, error) { panic("stub") }
func UnmarshalExtJSON(data []byte, canonical bool, val interface{}) error        { panic("stub") }
