package x
import "github.com/golang-jwt/jwt/v5"


	p1 := jwt.NewParser(jwt.WithValidMethods([]string{"HS256"}))
	p2 := jwt.NewParser()




	_, _ = p2.Parse(s, func(t *jwt.Token) (interface{}, error) { return key, nil })
	_, _ = p1.Parse(s, func(t *jwt.Token) (interface{}, error) { return key, nil })







