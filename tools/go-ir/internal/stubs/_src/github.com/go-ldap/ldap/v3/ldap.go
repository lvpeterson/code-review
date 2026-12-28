// Declaration-only stand-in for github.com/go-ldap/ldap/v3, written from its
// public API. Bodies panic. Used only when the real package is absent.
package ldap

const (
	ScopeBaseObject   = 0
	ScopeSingleLevel  = 1
	ScopeWholeSubtree = 2
)

const (
	NeverDerefAliases   = 0
	DerefInSearching    = 1
	DerefFindingBaseObj = 2
	DerefAlways         = 3
)

type Control interface {
	GetControlType() string
}

type SearchRequest struct {
	BaseDN       string
	Scope        int
	DerefAliases int
	SizeLimit    int
	TimeLimit    int
	TypesOnly    bool
	Filter       string
	Attributes   []string
	Controls     []Control
}

func NewSearchRequest(BaseDN string, Scope, DerefAliases, SizeLimit, TimeLimit int, TypesOnly bool, Filter string, Attributes []string, Controls []Control) *SearchRequest {
	panic("stub")
}

type Entry struct {
	DN         string
	Attributes []*EntryAttribute
}

func (e *Entry) GetAttributeValue(attribute string) string { panic("stub") }

type EntryAttribute struct {
	Name   string
	Values []string
}

type SearchResult struct {
	Entries []*Entry
}

type Conn struct{}

func Dial(network, addr string) (*Conn, error) { panic("stub") }
func DialURL(addr string) (*Conn, error)       { panic("stub") }

func (l *Conn) Close() error                                               { panic("stub") }
func (l *Conn) Bind(username, password string) error                       { panic("stub") }
func (l *Conn) Search(searchRequest *SearchRequest) (*SearchResult, error) { panic("stub") }

func EscapeFilter(filter string) string                { panic("stub") }
func EscapeDN(dn string) string                        { panic("stub") }
func CompileFilter(filter string) (interface{}, error) { panic("stub") }
