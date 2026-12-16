




































































	_, _ = jwt.Parse(s, func(t *jwt.Token) (interface{}, error) {
		return key, nil
	})
	_, _ = jwt.Parse(s, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errBad
		}
		return key, nil
	})

	_, _ = jwt.Parse(s, func(t *jwt.Token) (interface{}, error) { return key, nil }, jwt.WithValidMethods([]string{"HS256"}))



	_, _ = jwt.Parse(s, func(t *jwt.Token) (interface{}, error) {
		return key, nil
	})
	_, _ = jwt.ParseWithClaims(s, c, func(t *jwt.Token) (interface{}, error) {
		// t.Method is not read here
		return key, nil
	})
