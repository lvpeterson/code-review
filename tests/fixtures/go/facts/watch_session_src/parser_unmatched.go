package x
import "github.com/golang-jwt/jwt/v5"


	pa := jwt.NewParser(jwt.WithValidMethods([]string{"HS256"}))
	pb := jwt.NewParser()



	p := parser
	_, _ = p.Parse(s, func(t *jwt.Token) (interface{}, error) { return key, nil })








