// Declaration-only stand-in for github.com/labstack/echo/v4, written from its
// public API. Bodies panic. Used only when the real package is absent.
package echo

import (
	"context"
	"encoding"
	"encoding/json"
	"io"
	"io/fs"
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

type HandlerFunc func(c Context) error

type MiddlewareFunc func(next HandlerFunc) HandlerFunc

type HTTPErrorHandler func(err error, c Context)

type Logger interface {
	Print(i ...interface{})
	Printf(format string, args ...interface{})
	Debug(i ...interface{})
	Debugf(format string, args ...interface{})
	Info(i ...interface{})
	Infof(format string, args ...interface{})
	Warn(i ...interface{})
	Warnf(format string, args ...interface{})
	Error(i ...interface{})
	Errorf(format string, args ...interface{})
	Fatal(i ...interface{})
	Fatalf(format string, args ...interface{})
	Panic(i ...interface{})
	Panicf(format string, args ...interface{})
}

type Validator interface {
	Validate(i interface{}) error
}

type Renderer interface {
	Render(io.Writer, string, interface{}, Context) error
}

type BindUnmarshaler interface {
	UnmarshalParam(param string) error
}

type Binder interface {
	Bind(i interface{}, c Context) error
}

type DefaultBinder struct{}

func (b *DefaultBinder) Bind(i interface{}, c Context) error            { panic("stub") }
func (b *DefaultBinder) BindPathParams(c Context, i interface{}) error  { panic("stub") }
func (b *DefaultBinder) BindQueryParams(c Context, i interface{}) error { panic("stub") }
func (b *DefaultBinder) BindBody(c Context, i interface{}) error        { panic("stub") }
func (b *DefaultBinder) BindHeaders(c Context, i interface{}) error     { panic("stub") }

type ValueBinder struct{}

func QueryParamsBinder(c Context) *ValueBinder { panic("stub") }
func PathParamsBinder(c Context) *ValueBinder  { panic("stub") }
func FormFieldBinder(c Context) *ValueBinder   { panic("stub") }

func (b *ValueBinder) BindError() error                 { panic("stub") }
func (b *ValueBinder) BindErrors() []error              { panic("stub") }
func (b *ValueBinder) FailFast(value bool) *ValueBinder { panic("stub") }

// Generic helpers.
func QueryParam[T any](c Context, key string, opts ...any) (T, error) { panic("stub") }
func QueryParamOr[T any](c Context, key string, defaultValue T, opts ...any) (T, error) {
	panic("stub")
}
func QueryParams[T any](c Context, key string, opts ...any) ([]T, error) { panic("stub") }
func QueryParamsOr[T any](c Context, key string, defaultValue []T, opts ...any) ([]T, error) {
	panic("stub")
}
func PathParam[T any](c Context, paramName string, opts ...any) (T, error) { panic("stub") }
func PathParamOr[T any](c Context, paramName string, defaultValue T, opts ...any) (T, error) {
	panic("stub")
}
func FormParam[T any](c Context, key string, opts ...any) (T, error)                   { panic("stub") }
func FormParamOr[T any](c Context, key string, defaultValue T, opts ...any) (T, error) { panic("stub") }
func FormParams[T any](c Context, key string, opts ...any) ([]T, error)                { panic("stub") }
func FormParamsOr[T any](c Context, key string, defaultValue []T, opts ...any) ([]T, error) {
	panic("stub")
}
func ContextGet[T any](c Context, key string) (T, error)                   { panic("stub") }
func ContextGetOr[T any](c Context, key string, defaultValue T) (T, error) { panic("stub") }

type Response struct {
	Writer    http.ResponseWriter
	Status    int
	Size      int64
	Committed bool
}

func (r *Response) Header() http.Header         { panic("stub") }
func (r *Response) WriteHeader(code int)        { panic("stub") }
func (r *Response) Write(b []byte) (int, error) { panic("stub") }
func (r *Response) Flush()                      { panic("stub") }

type Context interface {
	Request() *http.Request
	SetRequest(r *http.Request)
	SetResponse(r *Response)
	Response() *Response
	IsTLS() bool
	IsWebSocket() bool
	Scheme() string
	RealIP() string
	Path() string
	SetPath(p string)
	Param(name string) string
	ParamNames() []string
	SetParamNames(names ...string)
	ParamValues() []string
	SetParamValues(values ...string)
	QueryParam(name string) string
	QueryParams() url.Values
	QueryString() string
	FormValue(name string) string
	FormParams() (url.Values, error)
	FormFile(name string) (*multipart.FileHeader, error)
	MultipartForm() (*multipart.Form, error)
	Cookie(name string) (*http.Cookie, error)
	SetCookie(cookie *http.Cookie)
	Cookies() []*http.Cookie
	Get(key string) interface{}
	Set(key string, val interface{})
	Bind(i interface{}) error
	Validate(i interface{}) error
	Render(code int, name string, data interface{}) error
	HTML(code int, html string) error
	HTMLBlob(code int, b []byte) error
	String(code int, s string) error
	JSON(code int, i interface{}) error
	JSONPretty(code int, i interface{}, indent string) error
	JSONBlob(code int, b []byte) error
	JSONP(code int, callback string, i interface{}) error
	JSONPBlob(code int, callback string, b []byte) error
	XML(code int, i interface{}) error
	XMLPretty(code int, i interface{}, indent string) error
	XMLBlob(code int, b []byte) error
	Blob(code int, contentType string, b []byte) error
	Stream(code int, contentType string, r io.Reader) error
	File(file string) error
	FileFS(file string, filesystem fs.FS) error
	Attachment(file string, name string) error
	Inline(file string, name string) error
	NoContent(code int) error
	Redirect(code int, url string) error
	Error(err error)
	Handler() HandlerFunc
	SetHandler(h HandlerFunc)
	Logger() Logger
	SetLogger(l Logger)
	Echo() *Echo
	Reset(r *http.Request, w http.ResponseWriter)
}

type HTTPError struct {
	Code     int         `json:"-"`
	Message  interface{} `json:"message"`
	Internal error       `json:"-"`
}

func NewHTTPError(code int, message ...interface{}) *HTTPError { panic("stub") }
func (he *HTTPError) Error() string                            { panic("stub") }

type Route struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Name   string `json:"name"`
}

type Group struct{}

func (g *Group) Use(middleware ...MiddlewareFunc)                { panic("stub") }
func (g *Group) Group(prefix string, m ...MiddlewareFunc) *Group { panic("stub") }
func (g *Group) Add(method, path string, handler HandlerFunc, middleware ...MiddlewareFunc) *Route {
	panic("stub")
}
func (g *Group) GET(path string, h HandlerFunc, m ...MiddlewareFunc) *Route    { panic("stub") }
func (g *Group) POST(path string, h HandlerFunc, m ...MiddlewareFunc) *Route   { panic("stub") }
func (g *Group) PUT(path string, h HandlerFunc, m ...MiddlewareFunc) *Route    { panic("stub") }
func (g *Group) PATCH(path string, h HandlerFunc, m ...MiddlewareFunc) *Route  { panic("stub") }
func (g *Group) DELETE(path string, h HandlerFunc, m ...MiddlewareFunc) *Route { panic("stub") }
func (g *Group) Static(pathPrefix, fsRoot string) *Route                       { panic("stub") }

type Echo struct {
	Binder           Binder
	Validator        Validator
	Renderer         Renderer
	HTTPErrorHandler HTTPErrorHandler
	Logger           Logger
	Server           *http.Server
	Debug            bool
	HideBanner       bool
	HidePort         bool
}

func New() *Echo { panic("stub") }

func (e *Echo) Use(middleware ...MiddlewareFunc)                { panic("stub") }
func (e *Echo) Pre(middleware ...MiddlewareFunc)                { panic("stub") }
func (e *Echo) Group(prefix string, m ...MiddlewareFunc) *Group { panic("stub") }
func (e *Echo) Add(method, path string, handler HandlerFunc, middleware ...MiddlewareFunc) *Route {
	panic("stub")
}
func (e *Echo) Any(path string, handler HandlerFunc, middleware ...MiddlewareFunc) []*Route {
	panic("stub")
}
func (e *Echo) GET(path string, h HandlerFunc, m ...MiddlewareFunc) *Route    { panic("stub") }
func (e *Echo) POST(path string, h HandlerFunc, m ...MiddlewareFunc) *Route   { panic("stub") }
func (e *Echo) PUT(path string, h HandlerFunc, m ...MiddlewareFunc) *Route    { panic("stub") }
func (e *Echo) PATCH(path string, h HandlerFunc, m ...MiddlewareFunc) *Route  { panic("stub") }
func (e *Echo) DELETE(path string, h HandlerFunc, m ...MiddlewareFunc) *Route { panic("stub") }
func (e *Echo) Static(pathPrefix, fsRoot string) *Route                       { panic("stub") }
func (e *Echo) File(path, file string, m ...MiddlewareFunc) *Route            { panic("stub") }
func (e *Echo) Routes() []*Route                                              { panic("stub") }
func (e *Echo) Start(address string) error                                    { panic("stub") }
func (e *Echo) StartTLS(address string, certFile, keyFile interface{}) error  { panic("stub") }
func (e *Echo) Shutdown(ctx context.Context) error                            { panic("stub") }
func (e *Echo) Close() error                                                  { panic("stub") }
func (e *Echo) ServeHTTP(w http.ResponseWriter, r *http.Request)              { panic("stub") }
func (e *Echo) NewContext(r *http.Request, w http.ResponseWriter) Context     { panic("stub") }

var (
	ErrNotFound     *HTTPError
	ErrUnauthorized *HTTPError
	ErrForbidden    *HTTPError
	ErrBadRequest   *HTTPError
)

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
