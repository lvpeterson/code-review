// Declaration-only stand-in for github.com/gin-gonic/gin, written from its
// public API. Bodies panic. Used only when the real package is absent.
package gin

import (
	"bufio"
	"context"
	"io"
	"io/fs"
	"mime/multipart"
	"net"
	"net/http"
	"time"

	"github.com/gin-gonic/gin/binding"
)

const (
	DebugMode   = "debug"
	ReleaseMode = "release"
	TestMode    = "test"
)

const (
	MIMEJSON              = "application/json"
	MIMEHTML              = "text/html"
	MIMEXML               = "application/xml"
	MIMEPlain             = "text/plain"
	MIMEPOSTForm          = "application/x-www-form-urlencoded"
	MIMEMultipartPOSTForm = "multipart/form-data"
)

type H map[string]any

type HandlerFunc func(*Context)

type HandlersChain []HandlerFunc

type Param struct {
	Key   string
	Value string
}

type Params []Param

func (ps Params) Get(name string) (string, bool) { panic("stub") }
func (ps Params) ByName(name string) string      { panic("stub") }

type Accounts map[string]string

type ResponseWriter interface {
	http.ResponseWriter
	http.Hijacker
	http.Flusher
	Status() int
	Size() int
	WriteString(string) (int, error)
	Written() bool
	WriteHeaderNow()
	Pusher() http.Pusher
}

type responseWriter struct {
	http.ResponseWriter
}

func (w *responseWriter) WriteHeader(code int)                         { panic("stub") }
func (w *responseWriter) WriteHeaderNow()                              { panic("stub") }
func (w *responseWriter) Write(data []byte) (int, error)               { panic("stub") }
func (w *responseWriter) WriteString(s string) (int, error)            { panic("stub") }
func (w *responseWriter) Status() int                                  { panic("stub") }
func (w *responseWriter) Size() int                                    { panic("stub") }
func (w *responseWriter) Written() bool                                { panic("stub") }
func (w *responseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) { panic("stub") }
func (w *responseWriter) Flush()                                       { panic("stub") }
func (w *responseWriter) Pusher() http.Pusher                          { panic("stub") }

type Error struct {
	Err  error
	Type uint64
	Meta any
}

type Context struct {
	Request  *http.Request
	Writer   ResponseWriter
	Params   Params
	Keys     map[string]any
	Errors   []*Error
	Accepted []string
}

func (c *Context) Copy() *Context                                         { panic("stub") }
func (c *Context) HandlerName() string                                    { panic("stub") }
func (c *Context) FullPath() string                                       { panic("stub") }
func (c *Context) Next()                                                  { panic("stub") }
func (c *Context) IsAborted() bool                                        { panic("stub") }
func (c *Context) Abort()                                                 { panic("stub") }
func (c *Context) AbortWithStatus(code int)                               { panic("stub") }
func (c *Context) AbortWithStatusJSON(code int, jsonObj any)              { panic("stub") }
func (c *Context) AbortWithStatusPureJSON(code int, jsonObj any)          { panic("stub") }
func (c *Context) AbortWithError(code int, err error) *Error              { panic("stub") }
func (c *Context) Error(err error) *Error                                 { panic("stub") }
func (c *Context) Set(key string, value any)                              { panic("stub") }
func (c *Context) Get(key string) (value any, exists bool)                { panic("stub") }
func (c *Context) MustGet(key string) any                                 { panic("stub") }
func (c *Context) GetString(key string) string                            { panic("stub") }
func (c *Context) GetBool(key string) bool                                { panic("stub") }
func (c *Context) GetInt(key string) int                                  { panic("stub") }
func (c *Context) GetInt64(key string) int64                              { panic("stub") }
func (c *Context) GetUint(key string) uint                                { panic("stub") }
func (c *Context) GetUint64(key string) uint64                            { panic("stub") }
func (c *Context) GetFloat64(key string) float64                          { panic("stub") }
func (c *Context) GetTime(key string) time.Time                           { panic("stub") }
func (c *Context) GetDuration(key string) time.Duration                   { panic("stub") }
func (c *Context) GetStringSlice(key string) []string                     { panic("stub") }
func (c *Context) GetStringMap(key string) map[string]any                 { panic("stub") }
func (c *Context) GetStringMapString(key string) map[string]string        { panic("stub") }
func (c *Context) GetStringMapStringSlice(key string) map[string][]string { panic("stub") }
func (c *Context) Param(key string) string                                { panic("stub") }
func (c *Context) AddParam(key, value string)                             { panic("stub") }
func (c *Context) Query(key string) string                                { panic("stub") }
func (c *Context) DefaultQuery(key, defaultValue string) string           { panic("stub") }
func (c *Context) GetQuery(key string) (string, bool)                     { panic("stub") }
func (c *Context) QueryArray(key string) []string                         { panic("stub") }
func (c *Context) GetQueryArray(key string) ([]string, bool)              { panic("stub") }
func (c *Context) QueryMap(key string) map[string]string                  { panic("stub") }
func (c *Context) GetQueryMap(key string) (map[string]string, bool)       { panic("stub") }
func (c *Context) PostForm(key string) string                             { panic("stub") }
func (c *Context) DefaultPostForm(key, defaultValue string) string        { panic("stub") }
func (c *Context) GetPostForm(key string) (string, bool)                  { panic("stub") }
func (c *Context) PostFormArray(key string) []string                      { panic("stub") }
func (c *Context) GetPostFormArray(key string) ([]string, bool)           { panic("stub") }
func (c *Context) PostFormMap(key string) map[string]string               { panic("stub") }
func (c *Context) GetPostFormMap(key string) (map[string]string, bool)    { panic("stub") }
func (c *Context) FormFile(name string) (*multipart.FileHeader, error)    { panic("stub") }
func (c *Context) MultipartForm() (*multipart.Form, error)                { panic("stub") }
func (c *Context) SaveUploadedFile(file *multipart.FileHeader, dst string, perm ...fs.FileMode) error {
	panic("stub")
}
func (c *Context) Bind(obj any) error                                       { panic("stub") }
func (c *Context) BindJSON(obj any) error                                   { panic("stub") }
func (c *Context) BindXML(obj any) error                                    { panic("stub") }
func (c *Context) BindQuery(obj any) error                                  { panic("stub") }
func (c *Context) BindYAML(obj any) error                                   { panic("stub") }
func (c *Context) BindTOML(obj any) error                                   { panic("stub") }
func (c *Context) BindPlain(obj any) error                                  { panic("stub") }
func (c *Context) BindHeader(obj any) error                                 { panic("stub") }
func (c *Context) BindUri(obj any) error                                    { panic("stub") }
func (c *Context) BindWith(obj any, b binding.Binding) error                { panic("stub") }
func (c *Context) MustBindWith(obj any, b binding.Binding) error            { panic("stub") }
func (c *Context) ShouldBind(obj any) error                                 { panic("stub") }
func (c *Context) ShouldBindJSON(obj any) error                             { panic("stub") }
func (c *Context) ShouldBindXML(obj any) error                              { panic("stub") }
func (c *Context) ShouldBindQuery(obj any) error                            { panic("stub") }
func (c *Context) ShouldBindYAML(obj any) error                             { panic("stub") }
func (c *Context) ShouldBindTOML(obj any) error                             { panic("stub") }
func (c *Context) ShouldBindHeader(obj any) error                           { panic("stub") }
func (c *Context) ShouldBindUri(obj any) error                              { panic("stub") }
func (c *Context) ShouldBindWith(obj any, b binding.Binding) error          { panic("stub") }
func (c *Context) ShouldBindBodyWith(obj any, bb binding.BindingBody) error { panic("stub") }
func (c *Context) ShouldBindBodyWithJSON(obj any) error                     { panic("stub") }
func (c *Context) ShouldBindBodyWithXML(obj any) error                      { panic("stub") }
func (c *Context) ShouldBindBodyWithYAML(obj any) error                     { panic("stub") }
func (c *Context) ShouldBindBodyWithTOML(obj any) error                     { panic("stub") }
func (c *Context) ShouldBindBodyWithPlain(obj any) error                    { panic("stub") }
func (c *Context) ClientIP() string                                         { panic("stub") }
func (c *Context) RemoteIP() string                                         { panic("stub") }
func (c *Context) ContentType() string                                      { panic("stub") }
func (c *Context) IsWebsocket() bool                                        { panic("stub") }
func (c *Context) GetHeader(key string) string                              { panic("stub") }
func (c *Context) GetRawData() ([]byte, error)                              { panic("stub") }
func (c *Context) Cookie(name string) (string, error)                       { panic("stub") }
func (c *Context) SetCookie(name, value string, maxAge int, path, domain string, secure, httpOnly bool) {
	panic("stub")
}
func (c *Context) SetSameSite(samesite http.SameSite)             { panic("stub") }
func (c *Context) Status(code int)                                { panic("stub") }
func (c *Context) Header(key, value string)                       { panic("stub") }
func (c *Context) Render(code int, r any)                         { panic("stub") }
func (c *Context) HTML(code int, name string, obj any)            { panic("stub") }
func (c *Context) JSON(code int, obj any)                         { panic("stub") }
func (c *Context) IndentedJSON(code int, obj any)                 { panic("stub") }
func (c *Context) SecureJSON(code int, obj any)                   { panic("stub") }
func (c *Context) JSONP(code int, obj any)                        { panic("stub") }
func (c *Context) AsciiJSON(code int, obj any)                    { panic("stub") }
func (c *Context) PureJSON(code int, obj any)                     { panic("stub") }
func (c *Context) XML(code int, obj any)                          { panic("stub") }
func (c *Context) YAML(code int, obj any)                         { panic("stub") }
func (c *Context) TOML(code int, obj any)                         { panic("stub") }
func (c *Context) ProtoBuf(code int, obj any)                     { panic("stub") }
func (c *Context) BSON(code int, obj any)                         { panic("stub") }
func (c *Context) String(code int, format string, values ...any)  { panic("stub") }
func (c *Context) Redirect(code int, location string)             { panic("stub") }
func (c *Context) Data(code int, contentType string, data []byte) { panic("stub") }
func (c *Context) DataFromReader(code int, contentLength int64, contentType string, reader io.Reader, extraHeaders map[string]string) {
	panic("stub")
}
func (c *Context) File(filepath string)                           { panic("stub") }
func (c *Context) FileFromFS(filepath string, fs http.FileSystem) { panic("stub") }
func (c *Context) FileAttachment(filepath, filename string)       { panic("stub") }
func (c *Context) SSEvent(name string, message any)               { panic("stub") }
func (c *Context) Stream(step func(w io.Writer) bool) bool        { panic("stub") }
func (c *Context) Negotiate(code int, config Negotiate)           { panic("stub") }
func (c *Context) NegotiateFormat(offered ...string) string       { panic("stub") }
func (c *Context) SetAccepted(formats ...string)                  { panic("stub") }
func (c *Context) Deadline() (deadline time.Time, ok bool)        { panic("stub") }
func (c *Context) Done() <-chan struct{}                          { panic("stub") }
func (c *Context) Err() error                                     { panic("stub") }
func (c *Context) Value(key any) any                              { panic("stub") }

var _ context.Context = (*Context)(nil)

type Negotiate struct {
	Offered  []string
	HTMLName string
	HTMLData any
	JSONData any
	XMLData  any
	YAMLData any
	Data     any
}

type RouteInfo struct {
	Method      string
	Path        string
	Handler     string
	HandlerFunc HandlerFunc
}

type RoutesInfo []RouteInfo

type IRoutes interface {
	Use(...HandlerFunc) IRoutes
	Handle(string, string, ...HandlerFunc) IRoutes
	Any(string, ...HandlerFunc) IRoutes
	GET(string, ...HandlerFunc) IRoutes
	POST(string, ...HandlerFunc) IRoutes
	DELETE(string, ...HandlerFunc) IRoutes
	PATCH(string, ...HandlerFunc) IRoutes
	PUT(string, ...HandlerFunc) IRoutes
	OPTIONS(string, ...HandlerFunc) IRoutes
	HEAD(string, ...HandlerFunc) IRoutes
	Match([]string, string, ...HandlerFunc) IRoutes
	StaticFile(string, string) IRoutes
	StaticFileFS(string, string, http.FileSystem) IRoutes
	Static(string, string) IRoutes
	StaticFS(string, http.FileSystem) IRoutes
}

type IRouter interface {
	IRoutes
	Group(string, ...HandlerFunc) *RouterGroup
}

type RouterGroup struct {
	Handlers HandlersChain
}

func (g *RouterGroup) Use(middleware ...HandlerFunc) IRoutes                           { panic("stub") }
func (g *RouterGroup) Group(relativePath string, handlers ...HandlerFunc) *RouterGroup { panic("stub") }
func (g *RouterGroup) BasePath() string                                                { panic("stub") }
func (g *RouterGroup) Handle(httpMethod, relativePath string, handlers ...HandlerFunc) IRoutes {
	panic("stub")
}
func (g *RouterGroup) POST(relativePath string, handlers ...HandlerFunc) IRoutes    { panic("stub") }
func (g *RouterGroup) GET(relativePath string, handlers ...HandlerFunc) IRoutes     { panic("stub") }
func (g *RouterGroup) DELETE(relativePath string, handlers ...HandlerFunc) IRoutes  { panic("stub") }
func (g *RouterGroup) PATCH(relativePath string, handlers ...HandlerFunc) IRoutes   { panic("stub") }
func (g *RouterGroup) PUT(relativePath string, handlers ...HandlerFunc) IRoutes     { panic("stub") }
func (g *RouterGroup) OPTIONS(relativePath string, handlers ...HandlerFunc) IRoutes { panic("stub") }
func (g *RouterGroup) HEAD(relativePath string, handlers ...HandlerFunc) IRoutes    { panic("stub") }
func (g *RouterGroup) Any(relativePath string, handlers ...HandlerFunc) IRoutes     { panic("stub") }
func (g *RouterGroup) Match(methods []string, relativePath string, handlers ...HandlerFunc) IRoutes {
	panic("stub")
}
func (g *RouterGroup) StaticFile(relativePath, filepath string) IRoutes { panic("stub") }
func (g *RouterGroup) StaticFileFS(relativePath, filepath string, fs http.FileSystem) IRoutes {
	panic("stub")
}
func (g *RouterGroup) Static(relativePath, root string) IRoutes                 { panic("stub") }
func (g *RouterGroup) StaticFS(relativePath string, fs http.FileSystem) IRoutes { panic("stub") }

type Engine struct {
	RouterGroup
	RedirectTrailingSlash  bool
	RedirectFixedPath      bool
	HandleMethodNotAllowed bool
	ForwardedByClientIP    bool
	MaxMultipartMemory     int64
}

func New() *Engine     { panic("stub") }
func Default() *Engine { panic("stub") }

func (engine *Engine) Use(middleware ...HandlerFunc) IRoutes              { panic("stub") }
func (engine *Engine) Routes() RoutesInfo                                 { panic("stub") }
func (engine *Engine) NoRoute(handlers ...HandlerFunc)                    { panic("stub") }
func (engine *Engine) NoMethod(handlers ...HandlerFunc)                   { panic("stub") }
func (engine *Engine) SetTrustedProxies(trustedProxies []string) error    { panic("stub") }
func (engine *Engine) LoadHTMLGlob(pattern string)                        { panic("stub") }
func (engine *Engine) LoadHTMLFiles(files ...string)                      { panic("stub") }
func (engine *Engine) Run(addr ...string) error                           { panic("stub") }
func (engine *Engine) RunTLS(addr, certFile, keyFile string) error        { panic("stub") }
func (engine *Engine) ServeHTTP(w http.ResponseWriter, req *http.Request) { panic("stub") }
func (engine *Engine) HandleContext(c *Context)                           { panic("stub") }

func SetMode(value string)                    { panic("stub") }
func Mode() string                            { panic("stub") }
func Logger() HandlerFunc                     { panic("stub") }
func Recovery() HandlerFunc                   { panic("stub") }
func BasicAuth(accounts Accounts) HandlerFunc { panic("stub") }
func WrapF(f http.HandlerFunc) HandlerFunc    { panic("stub") }
func WrapH(h http.Handler) HandlerFunc        { panic("stub") }
