package x
import "github.com/golang-jwt/jwt/v5"


	if c {
		p = jwt.NewParser()
	} else {
		p = jwt.NewParser(jwt.WithValidMethods([]string{"HS256"}))
	}
	_, _ = p.Parse(s, func(t *jwt.Token) (interface{}, error) { return key, nil })
