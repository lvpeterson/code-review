// Declaration-only stand-in for github.com/gofiber/fiber/v3, written from its
// public API. Bodies panic. Used only when the real package is absent. The
// fasthttp types of the real API are opaque placeholders here.
package fiber

import (
	"io"
	"mime/multipart"
	"time"
)

// RequestObject stands in for *fasthttp.Request and *fasthttp.RequestCtx.
type RequestObject struct{}

type Map map[string]any

type Storage interface {
	Get(key string) ([]byte, error)
	Set(key string, val []byte, exp time.Duration) error
	Delete(key string) error
}

type Range struct {
	Type   string
	Ranges []struct{ Start, End int64 }
}

type SendFileConfig struct {
	Compress bool
	Download bool
}

type Handler = func(Ctx) error

type Config struct {
	ServerHeader  string
	StrictRouting bool
	CaseSensitive bool
	BodyLimit     int
	AppName       string
	ReadTimeout   time.Duration
	WriteTimeout  time.Duration
	IdleTimeout   time.Duration
	ErrorHandler  func(Ctx, error) error
}

type ListenConfig struct {
	DisableStartupMessage bool
}

type Error struct {
	Code    int
	Message string
}

func (e *Error) Error() string                    { panic("stub") }
func NewError(code int, message ...string) *Error { panic("stub") }

type Router interface {
	Use(args ...any) Router
	Get(path string, handler any, handlers ...any) Router
	Head(path string, handler any, handlers ...any) Router
	Post(path string, handler any, handlers ...any) Router
	Put(path string, handler any, handlers ...any) Router
	Delete(path string, handler any, handlers ...any) Router
	Connect(path string, handler any, handlers ...any) Router
	Options(path string, handler any, handlers ...any) Router
	Trace(path string, handler any, handlers ...any) Router
	Patch(path string, handler any, handlers ...any) Router
	Add(methods []string, path string, handler any, handlers ...any) Router
	All(path string, handler any, handlers ...any) Router
	Group(prefix string, handlers ...any) Router
}

type App struct{}

func New(config ...Config) *App { panic("stub") }

func (app *App) Use(args ...any) Router                                  { panic("stub") }
func (app *App) Get(path string, handler any, handlers ...any) Router    { panic("stub") }
func (app *App) Head(path string, handler any, handlers ...any) Router   { panic("stub") }
func (app *App) Post(path string, handler any, handlers ...any) Router   { panic("stub") }
func (app *App) Put(path string, handler any, handlers ...any) Router    { panic("stub") }
func (app *App) Delete(path string, handler any, handlers ...any) Router { panic("stub") }
func (app *App) Patch(path string, handler any, handlers ...any) Router  { panic("stub") }
func (app *App) All(path string, handler any, handlers ...any) Router    { panic("stub") }
func (app *App) Group(prefix string, handlers ...any) Router             { panic("stub") }
func (app *App) Listen(addr string, config ...ListenConfig) error        { panic("stub") }
func (app *App) Shutdown() error                                         { panic("stub") }

type Bind struct{}

func (b *Bind) All(out any) error                  { panic("stub") }
func (b *Bind) Body(out any) error                 { panic("stub") }
func (b *Bind) CBOR(out any) error                 { panic("stub") }
func (b *Bind) Cookie(out any) error               { panic("stub") }
func (b *Bind) Form(out any) error                 { panic("stub") }
func (b *Bind) Header(out any) error               { panic("stub") }
func (b *Bind) JSON(out any) error                 { panic("stub") }
func (b *Bind) MsgPack(out any) error              { panic("stub") }
func (b *Bind) Query(out any) error                { panic("stub") }
func (b *Bind) URI(out any) error                  { panic("stub") }
func (b *Bind) XML(out any) error                  { panic("stub") }
func (b *Bind) Custom(name string, dest any) error { panic("stub") }

type RedirectConfig struct {
	Params  Map
	Queries map[string]string
}

type Redirect struct{}

func (r *Redirect) Status(code int) *Redirect                         { panic("stub") }
func (r *Redirect) To(location string) error                          { panic("stub") }
func (r *Redirect) Back(fallback ...string) error                     { panic("stub") }
func (r *Redirect) Route(name string, config ...RedirectConfig) error { panic("stub") }

func Params[V any](c Ctx, key string, defaultValue ...V) V       { panic("stub") }
func Query[V any](c Ctx, key string, defaultValue ...V) V        { panic("stub") }
func GetReqHeader[V any](c Ctx, key string, defaultValue ...V) V { panic("stub") }
func DomainParam[V any](c Ctx, key string, defaultValue ...V) V  { panic("stub") }
func Locals[V any](c Ctx, key any, value ...V) V                 { panic("stub") }
func ValueFromContext[T any](ctx any, key any) (T, bool)         { panic("stub") }

var _ io.Reader

type Ctx interface {
	AcceptEncoding(offers ...string) string
	AcceptLanguage(offers ...string) string
	AllCookies() map[string]string
	BaseURL() string
	Body() []byte
	BodyRaw() []byte
	BodyStream() io.Reader
	Charset() string
	Cookies(key string, defaultValue ...string) string
	FormFile(key string, defaultValue ...string) (*multipart.FileHeader, error)
	FormValue(key string, defaultValue ...string) string
	FullURL() string
	Get(key string, defaultValue ...string) string
	GetAll(key string, defaultValue ...string) []string
	GetHeaders() map[string][]string
	GetReqHeaders() map[string][]string
	Host() string
	Hostname() string
	IP() string
	IPs() []string
	Locals(key any, value ...any) any
	MediaType() string
	Method(override ...string) string
	MultipartForm() (*multipart.Form, error)
	OriginalURL() string
	Params(key string, defaultValue ...string) string
	Path(override ...string) string
	Port() string
	Protocol() string
	Queries() map[string]string
	Query(key string, defaultValue ...string) string
	Range(size int) (Range, error)
	Referer() string
	Request() *RequestObject
	RequestID() string
	SaveFile(fileheader *multipart.FileHeader, path string) error
	SaveFileToStorage(fileheader *multipart.FileHeader, path string, storage Storage) error
	Scheme() string
	Subdomains(offset ...int) []string
	UserAgent() string
	Add(key string, val ...string)
	Append(field string, values ...string)
	AutoFormat(body any) error
	CBOR(data any, ctype ...string) error
	Download(file string, filename ...string) error
	JSON(data any, ctype ...string) error
	JSONP(data any, callback ...string) error
	Location(path string)
	MsgPack(data any, ctype ...string) error
	Render(name string, bind any, layouts ...string) error
	Send(body []byte) error
	SendFile(file string, config ...SendFileConfig) error
	SendString(body string) error
	Set(key, val string)
	Write(p []byte) (int, error)
	WriteString(s string) (int, error)
	Writef(f string, a ...any) (int, error)
	XML(data any, ctype ...string) error
	Bind() *Bind
	Redirect() *Redirect
	Req() Req
	Res() Res
	Status(status int) Ctx
	Next() error
	ViewBind(vars Map) error
}

type Req interface {
	AcceptEncoding(offers ...string) string
	AcceptLanguage(offers ...string) string
	AllCookies() map[string]string
	BaseURL() string
	Body() []byte
	BodyRaw() []byte
	BodyStream() io.Reader
	Charset() string
	Cookies(key string, defaultValue ...string) string
	FormFile(key string, defaultValue ...string) (*multipart.FileHeader, error)
	FormValue(key string, defaultValue ...string) string
	FullURL() string
	Get(key string, defaultValue ...string) string
	GetAll(key string, defaultValue ...string) []string
	GetHeaders() map[string][]string
	GetReqHeaders() map[string][]string
	Host() string
	Hostname() string
	IP() string
	IPs() []string
	Locals(key any, value ...any) any
	MediaType() string
	Method(override ...string) string
	MultipartForm() (*multipart.Form, error)
	OriginalURL() string
	Params(key string, defaultValue ...string) string
	Path(override ...string) string
	Port() string
	Protocol() string
	Queries() map[string]string
	Query(key string, defaultValue ...string) string
	Range(size int) (Range, error)
	Referer() string
	Request() *RequestObject
	RequestID() string
	SaveFile(fileheader *multipart.FileHeader, path string) error
	SaveFileToStorage(fileheader *multipart.FileHeader, path string, storage Storage) error
	Scheme() string
	Subdomains(offset ...int) []string
	UserAgent() string
}

type Res interface {
	Add(key string, val ...string)
	Append(field string, values ...string)
	AutoFormat(body any) error
	CBOR(data any, ctype ...string) error
	Download(file string, filename ...string) error
	JSON(data any, ctype ...string) error
	JSONP(data any, callback ...string) error
	Location(path string)
	MsgPack(data any, ctype ...string) error
	Render(name string, bind any, layouts ...string) error
	Send(body []byte) error
	SendFile(file string, config ...SendFileConfig) error
	SendString(body string) error
	Set(key, val string)
	Write(p []byte) (int, error)
	WriteString(s string) (int, error)
	Writef(f string, a ...any) (int, error)
	XML(data any, ctype ...string) error
	Redirect() *Redirect
}

type DefaultCtx struct{}

func (c *DefaultCtx) AcceptEncoding(offers ...string) string            { panic("stub") }
func (c *DefaultCtx) AcceptLanguage(offers ...string) string            { panic("stub") }
func (c *DefaultCtx) AllCookies() map[string]string                     { panic("stub") }
func (c *DefaultCtx) BaseURL() string                                   { panic("stub") }
func (c *DefaultCtx) Body() []byte                                      { panic("stub") }
func (c *DefaultCtx) BodyRaw() []byte                                   { panic("stub") }
func (c *DefaultCtx) BodyStream() io.Reader                             { panic("stub") }
func (c *DefaultCtx) Charset() string                                   { panic("stub") }
func (c *DefaultCtx) Cookies(key string, defaultValue ...string) string { panic("stub") }
func (c *DefaultCtx) FormFile(key string, defaultValue ...string) (*multipart.FileHeader, error) {
	panic("stub")
}
func (c *DefaultCtx) FormValue(key string, defaultValue ...string) string          { panic("stub") }
func (c *DefaultCtx) FullURL() string                                              { panic("stub") }
func (c *DefaultCtx) Get(key string, defaultValue ...string) string                { panic("stub") }
func (c *DefaultCtx) GetAll(key string, defaultValue ...string) []string           { panic("stub") }
func (c *DefaultCtx) GetHeaders() map[string][]string                              { panic("stub") }
func (c *DefaultCtx) GetReqHeaders() map[string][]string                           { panic("stub") }
func (c *DefaultCtx) Host() string                                                 { panic("stub") }
func (c *DefaultCtx) Hostname() string                                             { panic("stub") }
func (c *DefaultCtx) IP() string                                                   { panic("stub") }
func (c *DefaultCtx) IPs() []string                                                { panic("stub") }
func (c *DefaultCtx) Locals(key any, value ...any) any                             { panic("stub") }
func (c *DefaultCtx) MediaType() string                                            { panic("stub") }
func (c *DefaultCtx) Method(override ...string) string                             { panic("stub") }
func (c *DefaultCtx) MultipartForm() (*multipart.Form, error)                      { panic("stub") }
func (c *DefaultCtx) OriginalURL() string                                          { panic("stub") }
func (c *DefaultCtx) Params(key string, defaultValue ...string) string             { panic("stub") }
func (c *DefaultCtx) Path(override ...string) string                               { panic("stub") }
func (c *DefaultCtx) Port() string                                                 { panic("stub") }
func (c *DefaultCtx) Protocol() string                                             { panic("stub") }
func (c *DefaultCtx) Queries() map[string]string                                   { panic("stub") }
func (c *DefaultCtx) Query(key string, defaultValue ...string) string              { panic("stub") }
func (c *DefaultCtx) Range(size int) (Range, error)                                { panic("stub") }
func (c *DefaultCtx) Referer() string                                              { panic("stub") }
func (c *DefaultCtx) Request() *RequestObject                                      { panic("stub") }
func (c *DefaultCtx) RequestID() string                                            { panic("stub") }
func (c *DefaultCtx) SaveFile(fileheader *multipart.FileHeader, path string) error { panic("stub") }
func (c *DefaultCtx) SaveFileToStorage(fileheader *multipart.FileHeader, path string, storage Storage) error {
	panic("stub")
}
func (c *DefaultCtx) Scheme() string                                        { panic("stub") }
func (c *DefaultCtx) Subdomains(offset ...int) []string                     { panic("stub") }
func (c *DefaultCtx) UserAgent() string                                     { panic("stub") }
func (c *DefaultCtx) Add(key string, val ...string)                         { panic("stub") }
func (c *DefaultCtx) Append(field string, values ...string)                 { panic("stub") }
func (c *DefaultCtx) AutoFormat(body any) error                             { panic("stub") }
func (c *DefaultCtx) CBOR(data any, ctype ...string) error                  { panic("stub") }
func (c *DefaultCtx) Download(file string, filename ...string) error        { panic("stub") }
func (c *DefaultCtx) JSON(data any, ctype ...string) error                  { panic("stub") }
func (c *DefaultCtx) JSONP(data any, callback ...string) error              { panic("stub") }
func (c *DefaultCtx) Location(path string)                                  { panic("stub") }
func (c *DefaultCtx) MsgPack(data any, ctype ...string) error               { panic("stub") }
func (c *DefaultCtx) Render(name string, bind any, layouts ...string) error { panic("stub") }
func (c *DefaultCtx) Send(body []byte) error                                { panic("stub") }
func (c *DefaultCtx) SendFile(file string, config ...SendFileConfig) error  { panic("stub") }
func (c *DefaultCtx) SendString(body string) error                          { panic("stub") }
func (c *DefaultCtx) Set(key, val string)                                   { panic("stub") }
func (c *DefaultCtx) Write(p []byte) (int, error)                           { panic("stub") }
func (c *DefaultCtx) WriteString(s string) (int, error)                     { panic("stub") }
func (c *DefaultCtx) Writef(f string, a ...any) (int, error)                { panic("stub") }
func (c *DefaultCtx) XML(data any, ctype ...string) error                   { panic("stub") }

func (c *DefaultCtx) Bind() *Bind             { panic("stub") }
func (c *DefaultCtx) Redirect() *Redirect     { panic("stub") }
func (c *DefaultCtx) Req() Req                { panic("stub") }
func (c *DefaultCtx) Res() Res                { panic("stub") }
func (c *DefaultCtx) Status(status int) Ctx   { panic("stub") }
func (c *DefaultCtx) Next() error             { panic("stub") }
func (c *DefaultCtx) ViewBind(vars Map) error { panic("stub") }

type DefaultReq struct{}

func (c *DefaultReq) AcceptEncoding(offers ...string) string            { panic("stub") }
func (c *DefaultReq) AcceptLanguage(offers ...string) string            { panic("stub") }
func (c *DefaultReq) AllCookies() map[string]string                     { panic("stub") }
func (c *DefaultReq) BaseURL() string                                   { panic("stub") }
func (c *DefaultReq) Body() []byte                                      { panic("stub") }
func (c *DefaultReq) BodyRaw() []byte                                   { panic("stub") }
func (c *DefaultReq) BodyStream() io.Reader                             { panic("stub") }
func (c *DefaultReq) Charset() string                                   { panic("stub") }
func (c *DefaultReq) Cookies(key string, defaultValue ...string) string { panic("stub") }
func (c *DefaultReq) FormFile(key string, defaultValue ...string) (*multipart.FileHeader, error) {
	panic("stub")
}
func (c *DefaultReq) FormValue(key string, defaultValue ...string) string          { panic("stub") }
func (c *DefaultReq) FullURL() string                                              { panic("stub") }
func (c *DefaultReq) Get(key string, defaultValue ...string) string                { panic("stub") }
func (c *DefaultReq) GetAll(key string, defaultValue ...string) []string           { panic("stub") }
func (c *DefaultReq) GetHeaders() map[string][]string                              { panic("stub") }
func (c *DefaultReq) GetReqHeaders() map[string][]string                           { panic("stub") }
func (c *DefaultReq) Host() string                                                 { panic("stub") }
func (c *DefaultReq) Hostname() string                                             { panic("stub") }
func (c *DefaultReq) IP() string                                                   { panic("stub") }
func (c *DefaultReq) IPs() []string                                                { panic("stub") }
func (c *DefaultReq) Locals(key any, value ...any) any                             { panic("stub") }
func (c *DefaultReq) MediaType() string                                            { panic("stub") }
func (c *DefaultReq) Method(override ...string) string                             { panic("stub") }
func (c *DefaultReq) MultipartForm() (*multipart.Form, error)                      { panic("stub") }
func (c *DefaultReq) OriginalURL() string                                          { panic("stub") }
func (c *DefaultReq) Params(key string, defaultValue ...string) string             { panic("stub") }
func (c *DefaultReq) Path(override ...string) string                               { panic("stub") }
func (c *DefaultReq) Port() string                                                 { panic("stub") }
func (c *DefaultReq) Protocol() string                                             { panic("stub") }
func (c *DefaultReq) Queries() map[string]string                                   { panic("stub") }
func (c *DefaultReq) Query(key string, defaultValue ...string) string              { panic("stub") }
func (c *DefaultReq) Range(size int) (Range, error)                                { panic("stub") }
func (c *DefaultReq) Referer() string                                              { panic("stub") }
func (c *DefaultReq) Request() *RequestObject                                      { panic("stub") }
func (c *DefaultReq) RequestID() string                                            { panic("stub") }
func (c *DefaultReq) SaveFile(fileheader *multipart.FileHeader, path string) error { panic("stub") }
func (c *DefaultReq) SaveFileToStorage(fileheader *multipart.FileHeader, path string, storage Storage) error {
	panic("stub")
}
func (c *DefaultReq) Scheme() string                    { panic("stub") }
func (c *DefaultReq) Subdomains(offset ...int) []string { panic("stub") }
func (c *DefaultReq) UserAgent() string                 { panic("stub") }

type DefaultRes struct{}

func (c *DefaultRes) Add(key string, val ...string)                         { panic("stub") }
func (c *DefaultRes) Append(field string, values ...string)                 { panic("stub") }
func (c *DefaultRes) AutoFormat(body any) error                             { panic("stub") }
func (c *DefaultRes) CBOR(data any, ctype ...string) error                  { panic("stub") }
func (c *DefaultRes) Download(file string, filename ...string) error        { panic("stub") }
func (c *DefaultRes) JSON(data any, ctype ...string) error                  { panic("stub") }
func (c *DefaultRes) JSONP(data any, callback ...string) error              { panic("stub") }
func (c *DefaultRes) Location(path string)                                  { panic("stub") }
func (c *DefaultRes) MsgPack(data any, ctype ...string) error               { panic("stub") }
func (c *DefaultRes) Render(name string, bind any, layouts ...string) error { panic("stub") }
func (c *DefaultRes) Send(body []byte) error                                { panic("stub") }
func (c *DefaultRes) SendFile(file string, config ...SendFileConfig) error  { panic("stub") }
func (c *DefaultRes) SendString(body string) error                          { panic("stub") }
func (c *DefaultRes) Set(key, val string)                                   { panic("stub") }
func (c *DefaultRes) Write(p []byte) (int, error)                           { panic("stub") }
func (c *DefaultRes) WriteString(s string) (int, error)                     { panic("stub") }
func (c *DefaultRes) Writef(f string, a ...any) (int, error)                { panic("stub") }
func (c *DefaultRes) XML(data any, ctype ...string) error                   { panic("stub") }

func (c *DefaultRes) Redirect() *Redirect { panic("stub") }
