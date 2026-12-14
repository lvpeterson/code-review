// Declaration-only stand-in for github.com/gofiber/fiber/v2, written from its
// public API. Bodies panic. Used only when the real package is absent. The
// fasthttp types of the real API are opaque placeholders here.
package fiber

import (
	"mime/multipart"
	"time"
)

// RequestObject stands in for *fasthttp.Request and *fasthttp.RequestCtx.
type RequestObject struct{}

type Map map[string]interface{}

type Handler = func(*Ctx) error

type Storage interface {
	Get(key string) ([]byte, error)
	Set(key string, val []byte, exp time.Duration) error
	Delete(key string) error
}

type Config struct {
	Prefork               bool
	ServerHeader          string
	StrictRouting         bool
	CaseSensitive         bool
	BodyLimit             int
	AppName               string
	ReadTimeout           time.Duration
	WriteTimeout          time.Duration
	IdleTimeout           time.Duration
	ErrorHandler          func(*Ctx, error) error
	DisableStartupMessage bool
}

type Error struct {
	Code    int
	Message string
}

func (e *Error) Error() string                    { panic("stub") }
func NewError(code int, message ...string) *Error { panic("stub") }

type Router interface {
	Use(args ...interface{}) Router
	Get(path string, handlers ...Handler) Router
	Head(path string, handlers ...Handler) Router
	Post(path string, handlers ...Handler) Router
	Put(path string, handlers ...Handler) Router
	Delete(path string, handlers ...Handler) Router
	Connect(path string, handlers ...Handler) Router
	Options(path string, handlers ...Handler) Router
	Trace(path string, handlers ...Handler) Router
	Patch(path string, handlers ...Handler) Router
	Add(method, path string, handlers ...Handler) Router
	Static(prefix, root string, config ...Static) Router
	All(path string, handlers ...Handler) Router
	Group(prefix string, handlers ...Handler) Router
}

type Static struct {
	Compress bool
	Browse   bool
	Index    string
}

type App struct{}

func New(config ...Config) *App { panic("stub") }

func (app *App) Use(args ...interface{}) Router                      { panic("stub") }
func (app *App) Get(path string, handlers ...Handler) Router         { panic("stub") }
func (app *App) Head(path string, handlers ...Handler) Router        { panic("stub") }
func (app *App) Post(path string, handlers ...Handler) Router        { panic("stub") }
func (app *App) Put(path string, handlers ...Handler) Router         { panic("stub") }
func (app *App) Delete(path string, handlers ...Handler) Router      { panic("stub") }
func (app *App) Patch(path string, handlers ...Handler) Router       { panic("stub") }
func (app *App) All(path string, handlers ...Handler) Router         { panic("stub") }
func (app *App) Add(method, path string, handlers ...Handler) Router { panic("stub") }
func (app *App) Static(prefix, root string, config ...Static) Router { panic("stub") }
func (app *App) Group(prefix string, handlers ...Handler) Router     { panic("stub") }
func (app *App) Listen(addr string) error                            { panic("stub") }
func (app *App) ListenTLS(addr, certFile, keyFile string) error      { panic("stub") }
func (app *App) Shutdown() error                                     { panic("stub") }

// Agent is the HTTP client returned by the package-level request helpers.
type Agent struct{}

func Get(url string) *Agent    { panic("stub") }
func Head(url string) *Agent   { panic("stub") }
func Post(url string) *Agent   { panic("stub") }
func Put(url string) *Agent    { panic("stub") }
func Patch(url string) *Agent  { panic("stub") }
func Delete(url string) *Agent { panic("stub") }

func (a *Agent) Bytes() (int, []byte, []error)  { panic("stub") }
func (a *Agent) String() (int, string, []error) { panic("stub") }

// DefaultCtx is named by a catalog row; it is the same type as Ctx here.
type DefaultCtx = Ctx

type Ctx struct{}

func (c *Ctx) AllParams() map[string]string                      { panic("stub") }
func (c *Ctx) Append(field string, values ...string)             { panic("stub") }
func (c *Ctx) BaseURL() string                                   { panic("stub") }
func (c *Ctx) Body() []byte                                      { panic("stub") }
func (c *Ctx) BodyParser(out interface{}) error                  { panic("stub") }
func (c *Ctx) BodyRaw() []byte                                   { panic("stub") }
func (c *Ctx) CookieParser(out interface{}) error                { panic("stub") }
func (c *Ctx) Cookies(key string, defaultValue ...string) string { panic("stub") }
func (c *Ctx) Download(file string, filename ...string) error    { panic("stub") }
func (c *Ctx) FormFile(key string, defaultValue ...string) (*multipart.FileHeader, error) {
	panic("stub")
}
func (c *Ctx) FormValue(key string, defaultValue ...string) string          { panic("stub") }
func (c *Ctx) Format(body interface{}) error                                { panic("stub") }
func (c *Ctx) Get(key string, defaultValue ...string) string                { panic("stub") }
func (c *Ctx) GetReqHeaders() map[string][]string                           { panic("stub") }
func (c *Ctx) Hostname() string                                             { panic("stub") }
func (c *Ctx) IP() string                                                   { panic("stub") }
func (c *Ctx) IPs() []string                                                { panic("stub") }
func (c *Ctx) JSON(data interface{}, ctype ...string) error                 { panic("stub") }
func (c *Ctx) JSONP(data interface{}, callback ...string) error             { panic("stub") }
func (c *Ctx) Locals(key interface{}, value ...interface{}) interface{}     { panic("stub") }
func (c *Ctx) Location(path string)                                         { panic("stub") }
func (c *Ctx) Method(override ...string) string                             { panic("stub") }
func (c *Ctx) MultipartForm() (*multipart.Form, error)                      { panic("stub") }
func (c *Ctx) Next() error                                                  { panic("stub") }
func (c *Ctx) OriginalURL() string                                          { panic("stub") }
func (c *Ctx) Params(key string, defaultValue ...string) string             { panic("stub") }
func (c *Ctx) ParamsInt(key string, defaultValue ...int) (int, error)       { panic("stub") }
func (c *Ctx) ParamsParser(out interface{}) error                           { panic("stub") }
func (c *Ctx) Path(override ...string) string                               { panic("stub") }
func (c *Ctx) Protocol() string                                             { panic("stub") }
func (c *Ctx) Queries() map[string]string                                   { panic("stub") }
func (c *Ctx) Query(key string, defaultValue ...string) string              { panic("stub") }
func (c *Ctx) QueryBool(key string, defaultValue ...bool) bool              { panic("stub") }
func (c *Ctx) QueryFloat(key string, defaultValue ...float64) float64       { panic("stub") }
func (c *Ctx) QueryInt(key string, defaultValue ...int) int                 { panic("stub") }
func (c *Ctx) QueryParser(out interface{}) error                            { panic("stub") }
func (c *Ctx) Redirect(location string, status ...int) error                { panic("stub") }
func (c *Ctx) RedirectBack(fallback string, status ...int) error            { panic("stub") }
func (c *Ctx) ReqHeaderParser(out interface{}) error                        { panic("stub") }
func (c *Ctx) Request() *RequestObject                                      { panic("stub") }
func (c *Ctx) Context() *RequestObject                                      { panic("stub") }
func (c *Ctx) SaveFile(fileheader *multipart.FileHeader, path string) error { panic("stub") }
func (c *Ctx) SaveFileToStorage(fileheader *multipart.FileHeader, path string, storage Storage) error {
	panic("stub")
}
func (c *Ctx) Send(body []byte) error                         { panic("stub") }
func (c *Ctx) SendFile(file string, compress ...bool) error   { panic("stub") }
func (c *Ctx) SendString(body string) error                   { panic("stub") }
func (c *Ctx) SendStatus(status int) error                    { panic("stub") }
func (c *Ctx) Set(key string, val string)                     { panic("stub") }
func (c *Ctx) Status(status int) *Ctx                         { panic("stub") }
func (c *Ctx) Subdomains(offset ...int) []string              { panic("stub") }
func (c *Ctx) Write(p []byte) (int, error)                    { panic("stub") }
func (c *Ctx) WriteString(s string) (int, error)              { panic("stub") }
func (c *Ctx) Writef(f string, a ...interface{}) (int, error) { panic("stub") }
func (c *Ctx) XML(data interface{}) error                     { panic("stub") }
