// Declaration-only stand-in for github.com/gofiber/fiber/v3/client, written
// from its public API. Bodies panic. Used only when the real package is absent.
package client

import "context"

type Config struct {
	Ctx    context.Context
	Body   any
	Header map[string]string
}

type Response struct{}

func (r *Response) Body() []byte    { panic("stub") }
func (r *Response) String() string  { panic("stub") }
func (r *Response) StatusCode() int { panic("stub") }

type Client struct{}

func New() *Client { panic("stub") }

func Get(url string, cfg ...Config) (*Response, error)    { panic("stub") }
func Post(url string, cfg ...Config) (*Response, error)   { panic("stub") }
func Put(url string, cfg ...Config) (*Response, error)    { panic("stub") }
func Patch(url string, cfg ...Config) (*Response, error)  { panic("stub") }
func Delete(url string, cfg ...Config) (*Response, error) { panic("stub") }
func Head(url string, cfg ...Config) (*Response, error)   { panic("stub") }

func (c *Client) Get(url string, cfg ...Config) (*Response, error)    { panic("stub") }
func (c *Client) Post(url string, cfg ...Config) (*Response, error)   { panic("stub") }
func (c *Client) Put(url string, cfg ...Config) (*Response, error)    { panic("stub") }
func (c *Client) Patch(url string, cfg ...Config) (*Response, error)  { panic("stub") }
func (c *Client) Delete(url string, cfg ...Config) (*Response, error) { panic("stub") }
func (c *Client) Head(url string, cfg ...Config) (*Response, error)   { panic("stub") }
