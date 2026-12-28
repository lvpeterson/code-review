package jwt

type Token struct{ Method any }

type Keyfunc func(*Token) (any, error)

func Parse(tokenString string, keyFunc Keyfunc, options ...any) (*Token, error) { return nil, nil }
