// Declaration-only stand-in for go.mongodb.org/mongo-driver/mongo/options, written from its public API.
// Bodies panic. Used only when the real package is absent.
package options

import "time"

type Credential struct {
	AuthMechanism string
	AuthSource    string
	Username      string
	Password      string
}

type ClientOptions struct{}

func Client() *ClientOptions { panic("stub") }

func (c *ClientOptions) ApplyURI(uri string) *ClientOptions               { panic("stub") }
func (c *ClientOptions) SetAuth(auth Credential) *ClientOptions           { panic("stub") }
func (c *ClientOptions) SetMaxPoolSize(u uint64) *ClientOptions           { panic("stub") }
func (c *ClientOptions) SetConnectTimeout(d time.Duration) *ClientOptions { panic("stub") }

type IndexOptions struct{}

type ReturnDocument int

const (
	Before ReturnDocument = iota
	After
)

type FindOptions struct{}

func Find() *FindOptions                                                 { panic("stub") }
func (o *FindOptions) SetLimit(i int64) *FindOptions                     { panic("stub") }
func (o *FindOptions) SetSkip(i int64) *FindOptions                      { panic("stub") }
func (o *FindOptions) SetSort(sort interface{}) *FindOptions             { panic("stub") }
func (o *FindOptions) SetProjection(projection interface{}) *FindOptions { panic("stub") }

type FindOneOptions struct{}

func FindOne() *FindOneOptions                                                 { panic("stub") }
func (o *FindOneOptions) SetSort(sort interface{}) *FindOneOptions             { panic("stub") }
func (o *FindOneOptions) SetProjection(projection interface{}) *FindOneOptions { panic("stub") }

type UpdateOptions struct{}

func Update() *UpdateOptions                             { panic("stub") }
func (o *UpdateOptions) SetUpsert(b bool) *UpdateOptions { panic("stub") }

type ReplaceOptions struct{}

func Replace() *ReplaceOptions                             { panic("stub") }
func (o *ReplaceOptions) SetUpsert(b bool) *ReplaceOptions { panic("stub") }

type DeleteOptions struct{}

func Delete() *DeleteOptions { panic("stub") }

type AggregateOptions struct{}

func Aggregate() *AggregateOptions                                   { panic("stub") }
func (o *AggregateOptions) SetAllowDiskUse(b bool) *AggregateOptions { panic("stub") }

type CountOptions struct{}

func Count() *CountOptions                             { panic("stub") }
func (o *CountOptions) SetLimit(i int64) *CountOptions { panic("stub") }

type FindOneAndUpdateOptions struct{}

func FindOneAndUpdate() *FindOneAndUpdateOptions                             { panic("stub") }
func (o *FindOneAndUpdateOptions) SetUpsert(b bool) *FindOneAndUpdateOptions { panic("stub") }
func (o *FindOneAndUpdateOptions) SetReturnDocument(rd ReturnDocument) *FindOneAndUpdateOptions {
	panic("stub")
}

type FindOneAndReplaceOptions struct{}

func FindOneAndReplace() *FindOneAndReplaceOptions                             { panic("stub") }
func (o *FindOneAndReplaceOptions) SetUpsert(b bool) *FindOneAndReplaceOptions { panic("stub") }
func (o *FindOneAndReplaceOptions) SetReturnDocument(rd ReturnDocument) *FindOneAndReplaceOptions {
	panic("stub")
}

type FindOneAndDeleteOptions struct{}

func FindOneAndDelete() *FindOneAndDeleteOptions { panic("stub") }

type InsertOneOptions struct{}

func InsertOne() *InsertOneOptions { panic("stub") }

type InsertManyOptions struct{}

func InsertMany() *InsertManyOptions                              { panic("stub") }
func (o *InsertManyOptions) SetOrdered(b bool) *InsertManyOptions { panic("stub") }
