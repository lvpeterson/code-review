package x



	if c {
		p = jwt.NewParser()
	} else {
		p = jwt.NewParser(jwt.WithValidMethods([]string{"HS256"}))
	}
	_, _ = p.Parse(s, func(t *jwt.Token) (interface{}, error) { return key, nil })
