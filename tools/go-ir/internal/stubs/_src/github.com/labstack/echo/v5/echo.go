// Declaration-only stand-in for github.com/labstack/echo/v5, written from its
// public API. Bodies panic. Used only when the real package is absent.
package echo

import (
	"context"
	"encoding"
	"encoding/json"
	"io"
	"io/fs"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/url"
	"time"
)

const (
	MIMEApplicationJSON = "application/json"
	MIMEApplicationXML  = "application/xml"
	MIMETextHTML        = "text/html"
	MIMETextPlain       = "text/plain"
	HeaderContentType   = "Content-Type"
	HeaderAuthorization = "Authorization"
	HeaderLocation      = "Location"
)

type Map map[string]interface{}

type HandlerFunc func(c *Context) error

type MiddlewareFunc func(next HandlerFunc) HandlerFunc

type HTTPErrorHandler func(c *Context, err error)

type Validator interface {
	Validate(i interface{}) error
}

type Renderer interface {
	Render(c *Context, w io.Writer, templateName string, data any) error
}

type BindUnmarshaler interface {
	UnmarshalParam(param string) error
}

type Binder interface {
	Bind(c *Context, target any) error
}

type DefaultBinder struct{}

func (b *DefaultBinder) Bind(c *Context, target any) error            { panic("stub") }
func (b *DefaultBinder) BindPathValues(c *Context, target any) error  { panic("stub") }
func (b *DefaultBinder) BindPathParams(c *Context, target any) error  { panic("stub") }
func (b *DefaultBinder) BindQueryParams(c *Context, target any) error { panic("stub") }
func (b *DefaultBinder) BindBody(c *Context, target any) error        { panic("stub") }
func (b *DefaultBinder) BindHeaders(c *Context, target any) error     { panic("stub") }

func BindBody(c *Context, target any) error        { panic("stub") }
func BindHeaders(c *Context, target any) error     { panic("stub") }
func BindPathValues(c *Context, target any) error  { panic("stub") }
func BindQueryParams(c *Context, target any) error { panic("stub") }

type ValueBinder struct{}

func QueryParamsBinder(c *Context) *ValueBinder { panic("stub") }
func PathValuesBinder(c *Context) *ValueBinder  { panic("stub") }
func FormFieldBinder(c *Context) *ValueBinder   { panic("stub") }

func (b *ValueBinder) BindError() error                 { panic("stub") }
func (b *ValueBinder) BindErrors() []error              { panic("stub") }
func (b *ValueBinder) FailFast(value bool) *ValueBinder { panic("stub") }

// Generic helpers.
func QueryParam[T any](c *Context, key string, opts ...any) (T, error) { panic("stub") }
func QueryParamOr[T any](c *Context, key string, defaultValue T, opts ...any) (T, error) {
	panic("stub")
}
func QueryParams[T any](c *Context, key string, opts ...any) ([]T, error) { panic("stub") }
func QueryParamsOr[T any](c *Context, key string, defaultValue []T, opts ...any) ([]T, error) {
	panic("stub")
}
func PathParam[T any](c *Context, paramName string, opts ...any) (T, error) { panic("stub") }
func PathParamOr[T any](c *Context, paramName string, defaultValue T, opts ...any) (T, error) {
	panic("stub")
}
func FormValue[T any](c *Context, key string, opts ...any) (T, error) { panic("stub") }
func FormValueOr[T any](c *Context, key string, defaultValue T, opts ...any) (T, error) {
	panic("stub")
}
func FormValues[T any](c *Context, key string, opts ...any) ([]T, error) { panic("stub") }
func FormValuesOr[T any](c *Context, key string, defaultValue []T, opts ...any) ([]T, error) {
	panic("stub")
}
func ContextGet[T any](c *Context, key string) (T, error)                   { panic("stub") }
func ContextGetOr[T any](c *Context, key string, defaultValue T) (T, error) { panic("stub") }

type Response struct {
	http.ResponseWriter
	Status    int
	Size      int64
	Committed bool
}

func (r *Response) Write(b []byte) (int, error) { panic("stub") }
func (r *Response) WriteHeader(code int)        { panic("stub") }
func (r *Response) Flush()                      { panic("stub") }

type PathValue struct {
	Name  string
	Value string
}

type PathValues []PathValue

func (p PathValues) Get(name string) (string, bool) { panic("stub") }

type Context struct{}

func (c *Context) Request() *http.Request                                 { panic("stub") }
func (c *Context) SetRequest(r *http.Request)                             { panic("stub") }
func (c *Context) Response() http.ResponseWriter                          { panic("stub") }
func (c *Context) SetResponse(r http.ResponseWriter)                      { panic("stub") }
func (c *Context) IsTLS() bool                                            { panic("stub") }
func (c *Context) IsWebSocket() bool                                      { panic("stub") }
func (c *Context) Scheme() string                                         { panic("stub") }
func (c *Context) RealIP() string                                         { panic("stub") }
func (c *Context) Path() string                                           { panic("stub") }
func (c *Context) Param(name string) string                               { panic("stub") }
func (c *Context) ParamOr(name, defaultValue string) string               { panic("stub") }
func (c *Context) PathValues() PathValues                                 { panic("stub") }
func (c *Context) SetPathValues(pathValues PathValues)                    { panic("stub") }
func (c *Context) QueryParam(name string) string                          { panic("stub") }
func (c *Context) QueryParamOr(name, defaultValue string) string          { panic("stub") }
func (c *Context) QueryParams() url.Values                                { panic("stub") }
func (c *Context) QueryString() string                                    { panic("stub") }
func (c *Context) FormValue(name string) string                           { panic("stub") }
func (c *Context) FormValueOr(name, defaultValue string) string           { panic("stub") }
func (c *Context) FormValues() (url.Values, error)                        { panic("stub") }
func (c *Context) FormParams() (url.Values, error)                        { panic("stub") }
func (c *Context) ParamValues() []string                                  { panic("stub") }
func (c *Context) FormFile(name string) (*multipart.FileHeader, error)    { panic("stub") }
func (c *Context) MultipartForm() (*multipart.Form, error)                { panic("stub") }
func (c *Context) Cookie(name string) (*http.Cookie, error)               { panic("stub") }
func (c *Context) SetCookie(cookie *http.Cookie)                          { panic("stub") }
func (c *Context) Cookies() []*http.Cookie                                { panic("stub") }
func (c *Context) Get(key string) any                                     { panic("stub") }
func (c *Context) Set(key string, val any)                                { panic("stub") }
func (c *Context) Bind(target any) error                                  { panic("stub") }
func (c *Context) Validate(i any) error                                   { panic("stub") }
func (c *Context) Render(code int, name string, data any) error           { panic("stub") }
func (c *Context) HTML(code int, html string) error                       { panic("stub") }
func (c *Context) HTMLBlob(code int, b []byte) error                      { panic("stub") }
func (c *Context) String(code int, s string) error                        { panic("stub") }
func (c *Context) JSON(code int, i any) error                             { panic("stub") }
func (c *Context) JSONPretty(code int, i any, indent string) error        { panic("stub") }
func (c *Context) JSONBlob(code int, b []byte) error                      { panic("stub") }
func (c *Context) JSONP(code int, callback string, i any) error           { panic("stub") }
func (c *Context) XML(code int, i any) error                              { panic("stub") }
func (c *Context) XMLPretty(code int, i any, indent string) error         { panic("stub") }
func (c *Context) XMLBlob(code int, b []byte) error                       { panic("stub") }
func (c *Context) Blob(code int, contentType string, b []byte) error      { panic("stub") }
func (c *Context) Stream(code int, contentType string, r io.Reader) error { panic("stub") }
func (c *Context) File(file string) error                                 { panic("stub") }
func (c *Context) FileFS(file string, filesystem fs.FS) error             { panic("stub") }
func (c *Context) Attachment(file, name string) error                     { panic("stub") }
func (c *Context) Inline(file, name string) error                         { panic("stub") }
func (c *Context) NoContent(code int) error                               { panic("stub") }
func (c *Context) Redirect(code int, url string) error                    { panic("stub") }
func (c *Context) Logger() *slog.Logger                                   { panic("stub") }

type HTTPError struct {
	Code    int    `json:"-"`
	Message string `json:"message"`
}

func NewHTTPError(code int, message string) *HTTPError { panic("stub") }
func (he *HTTPError) Error() string                    { panic("stub") }

type RouteInfo struct {
	Method string
	Path   string
	Name   string
}

type Group struct{}

func (g *Group) Use(middleware ...MiddlewareFunc)                                 { panic("stub") }
func (g *Group) Group(prefix string, m ...MiddlewareFunc) *Group                  { panic("stub") }
func (g *Group) GET(path string, h HandlerFunc, m ...MiddlewareFunc) RouteInfo    { panic("stub") }
func (g *Group) POST(path string, h HandlerFunc, m ...MiddlewareFunc) RouteInfo   { panic("stub") }
func (g *Group) PUT(path string, h HandlerFunc, m ...MiddlewareFunc) RouteInfo    { panic("stub") }
func (g *Group) PATCH(path string, h HandlerFunc, m ...MiddlewareFunc) RouteInfo  { panic("stub") }
func (g *Group) DELETE(path string, h HandlerFunc, m ...MiddlewareFunc) RouteInfo { panic("stub") }

type Echo struct {
	Binder           Binder
	Validator        Validator
	Renderer         Renderer
	HTTPErrorHandler HTTPErrorHandler
	Logger           *slog.Logger
}

func New() *Echo { panic("stub") }

func (e *Echo) Use(middleware ...MiddlewareFunc)                                 { panic("stub") }
func (e *Echo) Pre(middleware ...MiddlewareFunc)                                 { panic("stub") }
func (e *Echo) Group(prefix string, m ...MiddlewareFunc) *Group                  { panic("stub") }
func (e *Echo) GET(path string, h HandlerFunc, m ...MiddlewareFunc) RouteInfo    { panic("stub") }
func (e *Echo) POST(path string, h HandlerFunc, m ...MiddlewareFunc) RouteInfo   { panic("stub") }
func (e *Echo) PUT(path string, h HandlerFunc, m ...MiddlewareFunc) RouteInfo    { panic("stub") }
func (e *Echo) PATCH(path string, h HandlerFunc, m ...MiddlewareFunc) RouteInfo  { panic("stub") }
func (e *Echo) DELETE(path string, h HandlerFunc, m ...MiddlewareFunc) RouteInfo { panic("stub") }
func (e *Echo) Start(address string) error                                       { panic("stub") }
func (e *Echo) ServeHTTP(w http.ResponseWriter, r *http.Request)                 { panic("stub") }
func (e *Echo) Shutdown(ctx context.Context) error                               { panic("stub") }

var _ = []any{encoding.TextUnmarshaler(nil), json.Unmarshaler(nil), time.Second}

func (b *ValueBinder) Int64(sourceParam string, dest *int64) *ValueBinder            { panic("stub") }
func (b *ValueBinder) MustInt64(sourceParam string, dest *int64) *ValueBinder        { panic("stub") }
func (b *ValueBinder) Int64s(sourceParam string, dest *[]int64) *ValueBinder         { panic("stub") }
func (b *ValueBinder) MustInt64s(sourceParam string, dest *[]int64) *ValueBinder     { panic("stub") }
func (b *ValueBinder) Int32(sourceParam string, dest *int32) *ValueBinder            { panic("stub") }
func (b *ValueBinder) MustInt32(sourceParam string, dest *int32) *ValueBinder        { panic("stub") }
func (b *ValueBinder) Int32s(sourceParam string, dest *[]int32) *ValueBinder         { panic("stub") }
func (b *ValueBinder) MustInt32s(sourceParam string, dest *[]int32) *ValueBinder     { panic("stub") }
func (b *ValueBinder) Int16(sourceParam string, dest *int16) *ValueBinder            { panic("stub") }
func (b *ValueBinder) MustInt16(sourceParam string, dest *int16) *ValueBinder        { panic("stub") }
func (b *ValueBinder) Int16s(sourceParam string, dest *[]int16) *ValueBinder         { panic("stub") }
func (b *ValueBinder) MustInt16s(sourceParam string, dest *[]int16) *ValueBinder     { panic("stub") }
func (b *ValueBinder) Int8(sourceParam string, dest *int8) *ValueBinder              { panic("stub") }
func (b *ValueBinder) MustInt8(sourceParam string, dest *int8) *ValueBinder          { panic("stub") }
func (b *ValueBinder) Int8s(sourceParam string, dest *[]int8) *ValueBinder           { panic("stub") }
func (b *ValueBinder) MustInt8s(sourceParam string, dest *[]int8) *ValueBinder       { panic("stub") }
func (b *ValueBinder) Int(sourceParam string, dest *int) *ValueBinder                { panic("stub") }
func (b *ValueBinder) MustInt(sourceParam string, dest *int) *ValueBinder            { panic("stub") }
func (b *ValueBinder) Ints(sourceParam string, dest *[]int) *ValueBinder             { panic("stub") }
func (b *ValueBinder) MustInts(sourceParam string, dest *[]int) *ValueBinder         { panic("stub") }
func (b *ValueBinder) Uint64(sourceParam string, dest *uint64) *ValueBinder          { panic("stub") }
func (b *ValueBinder) MustUint64(sourceParam string, dest *uint64) *ValueBinder      { panic("stub") }
func (b *ValueBinder) Uint64s(sourceParam string, dest *[]uint64) *ValueBinder       { panic("stub") }
func (b *ValueBinder) MustUint64s(sourceParam string, dest *[]uint64) *ValueBinder   { panic("stub") }
func (b *ValueBinder) Uint32(sourceParam string, dest *uint32) *ValueBinder          { panic("stub") }
func (b *ValueBinder) MustUint32(sourceParam string, dest *uint32) *ValueBinder      { panic("stub") }
func (b *ValueBinder) Uint32s(sourceParam string, dest *[]uint32) *ValueBinder       { panic("stub") }
func (b *ValueBinder) MustUint32s(sourceParam string, dest *[]uint32) *ValueBinder   { panic("stub") }
func (b *ValueBinder) Uint16(sourceParam string, dest *uint16) *ValueBinder          { panic("stub") }
func (b *ValueBinder) MustUint16(sourceParam string, dest *uint16) *ValueBinder      { panic("stub") }
func (b *ValueBinder) Uint16s(sourceParam string, dest *[]uint16) *ValueBinder       { panic("stub") }
func (b *ValueBinder) MustUint16s(sourceParam string, dest *[]uint16) *ValueBinder   { panic("stub") }
func (b *ValueBinder) Uint8(sourceParam string, dest *uint8) *ValueBinder            { panic("stub") }
func (b *ValueBinder) MustUint8(sourceParam string, dest *uint8) *ValueBinder        { panic("stub") }
func (b *ValueBinder) Uint8s(sourceParam string, dest *[]uint8) *ValueBinder         { panic("stub") }
func (b *ValueBinder) MustUint8s(sourceParam string, dest *[]uint8) *ValueBinder     { panic("stub") }
func (b *ValueBinder) Uint(sourceParam string, dest *uint) *ValueBinder              { panic("stub") }
func (b *ValueBinder) MustUint(sourceParam string, dest *uint) *ValueBinder          { panic("stub") }
func (b *ValueBinder) Uints(sourceParam string, dest *[]uint) *ValueBinder           { panic("stub") }
func (b *ValueBinder) MustUints(sourceParam string, dest *[]uint) *ValueBinder       { panic("stub") }
func (b *ValueBinder) Float64(sourceParam string, dest *float64) *ValueBinder        { panic("stub") }
func (b *ValueBinder) MustFloat64(sourceParam string, dest *float64) *ValueBinder    { panic("stub") }
func (b *ValueBinder) Float64s(sourceParam string, dest *[]float64) *ValueBinder     { panic("stub") }
func (b *ValueBinder) MustFloat64s(sourceParam string, dest *[]float64) *ValueBinder { panic("stub") }
func (b *ValueBinder) Float32(sourceParam string, dest *float32) *ValueBinder        { panic("stub") }
func (b *ValueBinder) MustFloat32(sourceParam string, dest *float32) *ValueBinder    { panic("stub") }
func (b *ValueBinder) Float32s(sourceParam string, dest *[]float32) *ValueBinder     { panic("stub") }
func (b *ValueBinder) MustFloat32s(sourceParam string, dest *[]float32) *ValueBinder { panic("stub") }
func (b *ValueBinder) Bool(sourceParam string, dest *bool) *ValueBinder              { panic("stub") }
func (b *ValueBinder) MustBool(sourceParam string, dest *bool) *ValueBinder          { panic("stub") }
func (b *ValueBinder) Bools(sourceParam string, dest *[]bool) *ValueBinder           { panic("stub") }
func (b *ValueBinder) MustBools(sourceParam string, dest *[]bool) *ValueBinder       { panic("stub") }
func (b *ValueBinder) String(sourceParam string, dest *string) *ValueBinder          { panic("stub") }
func (b *ValueBinder) MustString(sourceParam string, dest *string) *ValueBinder      { panic("stub") }
func (b *ValueBinder) Strings(sourceParam string, dest *[]string) *ValueBinder       { panic("stub") }
func (b *ValueBinder) MustStrings(sourceParam string, dest *[]string) *ValueBinder   { panic("stub") }
func (b *ValueBinder) Duration(sourceParam string, dest *time.Duration) *ValueBinder { panic("stub") }
func (b *ValueBinder) MustDuration(sourceParam string, dest *time.Duration) *ValueBinder {
	panic("stub")
}
func (b *ValueBinder) Durations(sourceParam string, dest *[]time.Duration) *ValueBinder {
	panic("stub")
}
func (b *ValueBinder) MustDurations(sourceParam string, dest *[]time.Duration) *ValueBinder {
	panic("stub")
}
func (b *ValueBinder) Time(sourceParam string, dest *time.Time, layout string) *ValueBinder {
	panic("stub")
}
func (b *ValueBinder) MustTime(sourceParam string, dest *time.Time, layout string) *ValueBinder {
	panic("stub")
}
func (b *ValueBinder) Times(sourceParam string, dest *[]time.Time, layout string) *ValueBinder {
	panic("stub")
}
func (b *ValueBinder) MustTimes(sourceParam string, dest *[]time.Time, layout string) *ValueBinder {
	panic("stub")
}
func (b *ValueBinder) UnixTime(sourceParam string, dest *time.Time) *ValueBinder      { panic("stub") }
func (b *ValueBinder) MustUnixTime(sourceParam string, dest *time.Time) *ValueBinder  { panic("stub") }
func (b *ValueBinder) UnixTimeMilli(sourceParam string, dest *time.Time) *ValueBinder { panic("stub") }
func (b *ValueBinder) MustUnixTimeMilli(sourceParam string, dest *time.Time) *ValueBinder {
	panic("stub")
}
func (b *ValueBinder) UnixTimeNano(sourceParam string, dest *time.Time) *ValueBinder { panic("stub") }
func (b *ValueBinder) MustUnixTimeNano(sourceParam string, dest *time.Time) *ValueBinder {
	panic("stub")
}
func (b *ValueBinder) UnixTimeMillis(sourceParam string, dest *time.Time) *ValueBinder { panic("stub") }
func (b *ValueBinder) MustUnixTimeMillis(sourceParam string, dest *time.Time) *ValueBinder {
	panic("stub")
}
func (b *ValueBinder) UnixTimeNanos(sourceParam string, dest *time.Time) *ValueBinder { panic("stub") }
func (b *ValueBinder) MustUnixTimeNanos(sourceParam string, dest *time.Time) *ValueBinder {
	panic("stub")
}
func (b *ValueBinder) UnixTimes(sourceParam string, dest *[]time.Time) *ValueBinder { panic("stub") }
func (b *ValueBinder) MustUnixTimes(sourceParam string, dest *[]time.Time) *ValueBinder {
	panic("stub")
}
func (b *ValueBinder) BindUnmarshaler(sourceParam string, dest BindUnmarshaler) *ValueBinder {
	panic("stub")
}
func (b *ValueBinder) MustBindUnmarshaler(sourceParam string, dest BindUnmarshaler) *ValueBinder {
	panic("stub")
}
func (b *ValueBinder) BindWithDelimiter(sourceParam string, dest interface{}, delimiter string) *ValueBinder {
	panic("stub")
}
func (b *ValueBinder) MustBindWithDelimiter(sourceParam string, dest interface{}, delimiter string) *ValueBinder {
	panic("stub")
}
func (b *ValueBinder) JSONUnmarshaler(sourceParam string, dest json.Unmarshaler) *ValueBinder {
	panic("stub")
}
func (b *ValueBinder) MustJSONUnmarshaler(sourceParam string, dest json.Unmarshaler) *ValueBinder {
	panic("stub")
}
func (b *ValueBinder) TextUnmarshaler(sourceParam string, dest encoding.TextUnmarshaler) *ValueBinder {
	panic("stub")
}
func (b *ValueBinder) MustTextUnmarshaler(sourceParam string, dest encoding.TextUnmarshaler) *ValueBinder {
	panic("stub")
}
