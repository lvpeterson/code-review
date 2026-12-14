// Declaration-only stand-in for go.mongodb.org/mongo-driver/v2/mongo/options, written from its public API.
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

type FindOptionsBuilder struct{}

func Find() *FindOptionsBuilder                                                        { panic("stub") }
func (o *FindOptionsBuilder) SetLimit(i int64) *FindOptionsBuilder                     { panic("stub") }
func (o *FindOptionsBuilder) SetSkip(i int64) *FindOptionsBuilder                      { panic("stub") }
func (o *FindOptionsBuilder) SetSort(sort interface{}) *FindOptionsBuilder             { panic("stub") }
func (o *FindOptionsBuilder) SetProjection(projection interface{}) *FindOptionsBuilder { panic("stub") }

type FindOneOptionsBuilder struct{}

func FindOne() *FindOneOptionsBuilder                                            { panic("stub") }
func (o *FindOneOptionsBuilder) SetSort(sort interface{}) *FindOneOptionsBuilder { panic("stub") }
func (o *FindOneOptionsBuilder) SetProjection(projection interface{}) *FindOneOptionsBuilder {
	panic("stub")
}

type UpdateOptionsBuilder struct{}

func Update() *UpdateOptionsBuilder                                    { panic("stub") }
func (o *UpdateOptionsBuilder) SetUpsert(b bool) *UpdateOptionsBuilder { panic("stub") }

type ReplaceOptionsBuilder struct{}

func Replace() *ReplaceOptionsBuilder                                    { panic("stub") }
func (o *ReplaceOptionsBuilder) SetUpsert(b bool) *ReplaceOptionsBuilder { panic("stub") }

type DeleteOptionsBuilder struct{}

func Delete() *DeleteOptionsBuilder { panic("stub") }

type AggregateOptionsBuilder struct{}

func Aggregate() *AggregateOptionsBuilder                                          { panic("stub") }
func (o *AggregateOptionsBuilder) SetAllowDiskUse(b bool) *AggregateOptionsBuilder { panic("stub") }

type CountOptionsBuilder struct{}

func Count() *CountOptionsBuilder                                    { panic("stub") }
func (o *CountOptionsBuilder) SetLimit(i int64) *CountOptionsBuilder { panic("stub") }

type FindOneAndUpdateOptionsBuilder struct{}

func FindOneAndUpdate() *FindOneAndUpdateOptionsBuilder { panic("stub") }
func (o *FindOneAndUpdateOptionsBuilder) SetUpsert(b bool) *FindOneAndUpdateOptionsBuilder {
	panic("stub")
}
func (o *FindOneAndUpdateOptionsBuilder) SetReturnDocument(rd ReturnDocument) *FindOneAndUpdateOptionsBuilder {
	panic("stub")
}

type FindOneAndReplaceOptionsBuilder struct{}

func FindOneAndReplace() *FindOneAndReplaceOptionsBuilder { panic("stub") }
func (o *FindOneAndReplaceOptionsBuilder) SetUpsert(b bool) *FindOneAndReplaceOptionsBuilder {
	panic("stub")
}
func (o *FindOneAndReplaceOptionsBuilder) SetReturnDocument(rd ReturnDocument) *FindOneAndReplaceOptionsBuilder {
	panic("stub")
}

type FindOneAndDeleteOptionsBuilder struct{}

func FindOneAndDelete() *FindOneAndDeleteOptionsBuilder { panic("stub") }

type InsertOneOptionsBuilder struct{}

func InsertOne() *InsertOneOptionsBuilder { panic("stub") }

type InsertManyOptionsBuilder struct{}

func InsertMany() *InsertManyOptionsBuilder                                     { panic("stub") }
func (o *InsertManyOptionsBuilder) SetOrdered(b bool) *InsertManyOptionsBuilder { panic("stub") }
