// Declaration-only stand-in for github.com/go-resty/resty/v2, written from its
// public API. Bodies panic. Used only when the real package is absent.
package resty

import (
	"context"
	"io"
	"net/http"
	"time"
)

type Client struct{}

func New() *Client                          { panic("stub") }
func NewWithClient(hc *http.Client) *Client { panic("stub") }

func (c *Client) R() *Request                               { panic("stub") }
func (c *Client) SetBaseURL(url string) *Client             { panic("stub") }
func (c *Client) SetHostURL(url string) *Client             { panic("stub") }
func (c *Client) SetOutputDirectory(dirPath string) *Client { panic("stub") }
func (c *Client) SetProxy(proxyURL string) *Client          { panic("stub") }
func (c *Client) SetHeader(header, value string) *Client    { panic("stub") }
func (c *Client) SetAuthToken(token string) *Client         { panic("stub") }
func (c *Client) SetTimeout(timeout time.Duration) *Client  { panic("stub") }
func (c *Client) SetDebug(d bool) *Client                   { panic("stub") }

type Request struct {
	URL    string
	Method string
}

func (r *Request) SetContext(ctx context.Context) *Request       { panic("stub") }
func (r *Request) SetHeader(header, value string) *Request       { panic("stub") }
func (r *Request) SetQueryParam(param, value string) *Request    { panic("stub") }
func (r *Request) SetPathParam(param, value string) *Request     { panic("stub") }
func (r *Request) SetBody(body interface{}) *Request             { panic("stub") }
func (r *Request) SetResult(res interface{}) *Request            { panic("stub") }
func (r *Request) SetError(err interface{}) *Request             { panic("stub") }
func (r *Request) SetOutput(file string) *Request                { panic("stub") }
func (r *Request) Get(url string) (*Response, error)             { panic("stub") }
func (r *Request) Head(url string) (*Response, error)            { panic("stub") }
func (r *Request) Post(url string) (*Response, error)            { panic("stub") }
func (r *Request) Put(url string) (*Response, error)             { panic("stub") }
func (r *Request) Patch(url string) (*Response, error)           { panic("stub") }
func (r *Request) Delete(url string) (*Response, error)          { panic("stub") }
func (r *Request) Options(url string) (*Response, error)         { panic("stub") }
func (r *Request) Execute(method, url string) (*Response, error) { panic("stub") }

type Response struct {
	Request     *Request
	RawResponse *http.Response
}

func (r *Response) Body() []byte            { panic("stub") }
func (r *Response) Status() string          { panic("stub") }
func (r *Response) StatusCode() int         { panic("stub") }
func (r *Response) Result() interface{}     { panic("stub") }
func (r *Response) Error() interface{}      { panic("stub") }
func (r *Response) Header() http.Header     { panic("stub") }
func (r *Response) Cookies() []*http.Cookie { panic("stub") }
func (r *Response) String() string          { panic("stub") }
func (r *Response) RawBody() io.ReadCloser  { panic("stub") }
