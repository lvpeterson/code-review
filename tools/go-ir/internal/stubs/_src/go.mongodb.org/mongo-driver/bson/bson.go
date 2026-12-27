// Declaration-only stand-in for go.mongodb.org/mongo-driver/bson, written from its public API.
// Bodies panic. Used only when the real package is absent.
package bson

import "go.mongodb.org/mongo-driver/bson/primitive"

type D = primitive.D
type E = primitive.E
type M = primitive.M
type A = primitive.A
type ObjectID = primitive.ObjectID

type Raw []byte

func Marshal(val interface{}) ([]byte, error)                                    { panic("stub") }
func Unmarshal(data []byte, val interface{}) error                               { panic("stub") }
func MarshalExtJSON(val interface{}, canonical, escapeHTML bool) ([]byte, error) { panic("stub") }
func UnmarshalExtJSON(data []byte, canonical bool, val interface{}) error        { panic("stub") }
