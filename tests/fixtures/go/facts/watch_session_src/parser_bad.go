








	p := parser
	_, _ = p.Parse(s, func(t *jwt.Token) (interface{}, error) { return key, nil })
