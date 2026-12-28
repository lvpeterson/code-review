package x
import "github.com/golang-jwt/jwt/v5"


	p := jwt.NewParser(jwt.WithValidMethods([]string{"HS256"}))
	q := jwt.NewParser()
	p = q
	_, _ = p.Parse(s, func(t *jwt.Token) (interface{}, error) { return key, nil })
