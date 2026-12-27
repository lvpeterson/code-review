package repo

import "net/http"

// Fix 2 shapes: a generic write, a method write on the receiver and an outbound request.

func SaveT[T any](v *T) { G.Create(v) }

type Rec struct{ Role string }

func (u *Rec) Save() { G.Create(u) }

func Fetch(u string) { http.Get(u) }
