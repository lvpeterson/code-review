package fiber

type Ctx struct{}

func (c *Ctx) Params(key string, defaultValue ...string) string { return "" }
func (c *Ctx) JSON(data any) error                              { return nil }
func (c *Ctx) SendString(body string) error                     { return nil }
func (c *Ctx) SendStatus(status int) error                      { return nil }
func (c *Ctx) Get(key string, defaultValue ...string) string    { return "" }
func (c *Ctx) Next() error                                      { return nil }

type Handler = func(*Ctx) error

type Router interface {
	Use(args ...any) Router
	Get(path string, handlers ...Handler) Router
	Post(path string, handlers ...Handler) Router
	Group(prefix string, handlers ...Handler) Router
}

type App struct{}

func New() *App { return &App{} }

func (a *App) Use(args ...any) Router                          { return a }
func (a *App) Get(path string, handlers ...Handler) Router     { return a }
func (a *App) Post(path string, handlers ...Handler) Router    { return a }
func (a *App) Group(prefix string, handlers ...Handler) Router { return a }
func (a *App) Listen(addr string) error                        { return nil }

func (a *App) Route(prefix string, fn func(router Router), name ...string) Router { fn(a); return a }
func (a *App) Mount(prefix string, app *App) Router                              { return a }
