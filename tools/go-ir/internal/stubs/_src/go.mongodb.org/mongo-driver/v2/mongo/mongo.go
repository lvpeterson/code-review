// Declaration-only stand-in for go.mongodb.org/mongo-driver/v2/mongo, written from its public API.
// Bodies panic. Used only when the real package is absent.
package mongo

import (
	"context"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

var ErrNoDocuments error
var ErrClientDisconnected error

type Pipeline []bson.D

func Connect(opts ...*options.ClientOptions) (*Client, error) { panic("stub") }

type Client struct{}

func (c *Client) Database(name string, opts ...any) *Database { panic("stub") }
func (c *Client) Disconnect(ctx context.Context) error        { panic("stub") }
func (c *Client) Ping(ctx context.Context, rp any) error      { panic("stub") }
func (c *Client) ListDatabaseNames(ctx context.Context, filter interface{}, opts ...any) ([]string, error) {
	panic("stub")
}
func (c *Client) ListDatabases(ctx context.Context, filter interface{}, opts ...any) (ListDatabasesResult, error) {
	panic("stub")
}
func (c *Client) Watch(ctx context.Context, pipeline interface{}, opts ...any) (*ChangeStream, error) {
	panic("stub")
}
func (c *Client) BulkWrite(ctx context.Context, models []ClientWriteModel, opts ...any) (*ClientBulkWriteResult, error) {
	panic("stub")
}

type ListDatabasesResult struct {
	Databases []DatabaseSpecification
	TotalSize int64
}

type DatabaseSpecification struct {
	Name  string
	Empty bool
}

type ClientBulkWriteResult struct{}

type ClientWriteModel interface{}

type Database struct{}

func (db *Database) Name() string                                    { panic("stub") }
func (db *Database) Client() *Client                                 { panic("stub") }
func (db *Database) Collection(name string, opts ...any) *Collection { panic("stub") }
func (db *Database) Aggregate(ctx context.Context, pipeline interface{}, opts ...any) (*Cursor, error) {
	panic("stub")
}
func (db *Database) CreateView(ctx context.Context, viewName, viewOn string, pipeline interface{}, opts ...any) error {
	panic("stub")
}
func (db *Database) ListCollectionNames(ctx context.Context, filter interface{}, opts ...any) ([]string, error) {
	panic("stub")
}
func (db *Database) ListCollectionSpecifications(ctx context.Context, filter interface{}, opts ...any) ([]CollectionSpecification, error) {
	panic("stub")
}
func (db *Database) ListCollections(ctx context.Context, filter interface{}, opts ...any) (*Cursor, error) {
	panic("stub")
}
func (db *Database) RunCommand(ctx context.Context, runCommand interface{}, opts ...any) *SingleResult {
	panic("stub")
}
func (db *Database) RunCommandCursor(ctx context.Context, runCommand interface{}, opts ...any) (*Cursor, error) {
	panic("stub")
}
func (db *Database) Watch(ctx context.Context, pipeline interface{}, opts ...any) (*ChangeStream, error) {
	panic("stub")
}
func (db *Database) Drop(ctx context.Context) error { panic("stub") }

type CollectionSpecification struct {
	Name string
	Type string
}

type Collection struct{}

func (coll *Collection) Name() string                   { panic("stub") }
func (coll *Collection) Database() *Database            { panic("stub") }
func (coll *Collection) Drop(ctx context.Context) error { panic("stub") }
func (coll *Collection) BulkWrite(ctx context.Context, models []WriteModel, opts ...any) (*BulkWriteResult, error) {
	panic("stub")
}
func (coll *Collection) InsertOne(ctx context.Context, document interface{}, opts ...any) (*InsertOneResult, error) {
	panic("stub")
}
func (coll *Collection) InsertMany(ctx context.Context, documents interface{}, opts ...any) (*InsertManyResult, error) {
	panic("stub")
}
func (coll *Collection) DeleteOne(ctx context.Context, filter interface{}, opts ...any) (*DeleteResult, error) {
	panic("stub")
}
func (coll *Collection) DeleteMany(ctx context.Context, filter interface{}, opts ...any) (*DeleteResult, error) {
	panic("stub")
}
func (coll *Collection) UpdateByID(ctx context.Context, id interface{}, update interface{}, opts ...any) (*UpdateResult, error) {
	panic("stub")
}
func (coll *Collection) UpdateOne(ctx context.Context, filter interface{}, update interface{}, opts ...any) (*UpdateResult, error) {
	panic("stub")
}
func (coll *Collection) UpdateMany(ctx context.Context, filter interface{}, update interface{}, opts ...any) (*UpdateResult, error) {
	panic("stub")
}
func (coll *Collection) ReplaceOne(ctx context.Context, filter interface{}, replacement interface{}, opts ...any) (*UpdateResult, error) {
	panic("stub")
}
func (coll *Collection) Aggregate(ctx context.Context, pipeline interface{}, opts ...any) (*Cursor, error) {
	panic("stub")
}
func (coll *Collection) CountDocuments(ctx context.Context, filter interface{}, opts ...any) (int64, error) {
	panic("stub")
}
func (coll *Collection) EstimatedDocumentCount(ctx context.Context, opts ...any) (int64, error) {
	panic("stub")
}
func (coll *Collection) Distinct(ctx context.Context, fieldName string, filter interface{}, opts ...any) *DistinctResult {
	panic("stub")
}

type DistinctResult struct{}

func (d *DistinctResult) Decode(v interface{}) error { panic("stub") }
func (d *DistinctResult) Err() error                 { panic("stub") }

func (coll *Collection) Find(ctx context.Context, filter interface{}, opts ...any) (*Cursor, error) {
	panic("stub")
}
func (coll *Collection) FindOne(ctx context.Context, filter interface{}, opts ...any) *SingleResult {
	panic("stub")
}
func (coll *Collection) FindOneAndDelete(ctx context.Context, filter interface{}, opts ...any) *SingleResult {
	panic("stub")
}
func (coll *Collection) FindOneAndReplace(ctx context.Context, filter interface{}, replacement interface{}, opts ...any) *SingleResult {
	panic("stub")
}
func (coll *Collection) FindOneAndUpdate(ctx context.Context, filter interface{}, update interface{}, opts ...any) *SingleResult {
	panic("stub")
}
func (coll *Collection) Watch(ctx context.Context, pipeline interface{}, opts ...any) (*ChangeStream, error) {
	panic("stub")
}

type Cursor struct {
	Current bson.Raw
}

func (c *Cursor) ID() int64                                          { panic("stub") }
func (c *Cursor) Next(ctx context.Context) bool                      { panic("stub") }
func (c *Cursor) TryNext(ctx context.Context) bool                   { panic("stub") }
func (c *Cursor) Decode(val interface{}) error                       { panic("stub") }
func (c *Cursor) Err() error                                         { panic("stub") }
func (c *Cursor) Close(ctx context.Context) error                    { panic("stub") }
func (c *Cursor) All(ctx context.Context, results interface{}) error { panic("stub") }

type ChangeStream struct{}

func (cs *ChangeStream) Next(ctx context.Context) bool   { panic("stub") }
func (cs *ChangeStream) Decode(val interface{}) error    { panic("stub") }
func (cs *ChangeStream) Close(ctx context.Context) error { panic("stub") }

type SingleResult struct{}

func (sr *SingleResult) Decode(v interface{}) error { panic("stub") }
func (sr *SingleResult) Err() error                 { panic("stub") }
func (sr *SingleResult) Raw() (bson.Raw, error)     { panic("stub") }

type InsertOneResult struct{ InsertedID interface{} }
type InsertManyResult struct{ InsertedIDs []interface{} }
type DeleteResult struct{ DeletedCount int64 }
type UpdateResult struct {
	MatchedCount  int64
	ModifiedCount int64
	UpsertedCount int64
	UpsertedID    interface{}
}
type BulkWriteResult struct {
	InsertedCount int64
	MatchedCount  int64
	ModifiedCount int64
	DeletedCount  int64
}

type WriteModel interface{}

type InsertOneModel struct{}

func NewInsertOneModel() *InsertOneModel                                { panic("stub") }
func (iom *InsertOneModel) SetDocument(doc interface{}) *InsertOneModel { panic("stub") }

type DeleteOneModel struct{}

func NewDeleteOneModel() *DeleteOneModel                                 { panic("stub") }
func (dom *DeleteOneModel) SetFilter(filter interface{}) *DeleteOneModel { panic("stub") }

type DeleteManyModel struct{}

func NewDeleteManyModel() *DeleteManyModel                                 { panic("stub") }
func (dmm *DeleteManyModel) SetFilter(filter interface{}) *DeleteManyModel { panic("stub") }

type ReplaceOneModel struct{}

func NewReplaceOneModel() *ReplaceOneModel                                   { panic("stub") }
func (rom *ReplaceOneModel) SetFilter(filter interface{}) *ReplaceOneModel   { panic("stub") }
func (rom *ReplaceOneModel) SetReplacement(rep interface{}) *ReplaceOneModel { panic("stub") }

type UpdateOneModel struct{}

func NewUpdateOneModel() *UpdateOneModel                                 { panic("stub") }
func (uom *UpdateOneModel) SetFilter(filter interface{}) *UpdateOneModel { panic("stub") }
func (uom *UpdateOneModel) SetUpdate(update interface{}) *UpdateOneModel { panic("stub") }

type UpdateManyModel struct{}

func NewUpdateManyModel() *UpdateManyModel                                 { panic("stub") }
func (umm *UpdateManyModel) SetFilter(filter interface{}) *UpdateManyModel { panic("stub") }
func (umm *UpdateManyModel) SetUpdate(update interface{}) *UpdateManyModel { panic("stub") }

type ClientInsertOneModel struct{}

func (iom *ClientInsertOneModel) SetDocument(doc interface{}) *ClientInsertOneModel { panic("stub") }

type ClientDeleteOneModel struct{}

func (dom *ClientDeleteOneModel) SetFilter(filter interface{}) *ClientDeleteOneModel { panic("stub") }

type ClientDeleteManyModel struct{}

func (dmm *ClientDeleteManyModel) SetFilter(filter interface{}) *ClientDeleteManyModel { panic("stub") }

type ClientReplaceOneModel struct{}

func (rom *ClientReplaceOneModel) SetFilter(filter interface{}) *ClientReplaceOneModel { panic("stub") }
func (rom *ClientReplaceOneModel) SetReplacement(rep interface{}) *ClientReplaceOneModel {
	panic("stub")
}

type ClientUpdateOneModel struct{}

func (uom *ClientUpdateOneModel) SetFilter(filter interface{}) *ClientUpdateOneModel { panic("stub") }
func (uom *ClientUpdateOneModel) SetUpdate(update interface{}) *ClientUpdateOneModel { panic("stub") }

type ClientUpdateManyModel struct{}

func (umm *ClientUpdateManyModel) SetFilter(filter interface{}) *ClientUpdateManyModel { panic("stub") }
func (umm *ClientUpdateManyModel) SetUpdate(update interface{}) *ClientUpdateManyModel { panic("stub") }

type IndexModel struct {
	Keys    interface{}
	Options *options.IndexOptions
}

var _ bson.ObjectID
