package main

func AuthRequired() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !ok(c) {
			log.Println("denied")
			c.AbortWithStatus(401)
		}
	}
}

func NoLog() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !ok(c) {
			c.AbortWithStatus(401)
		}
	}
}

func Passive() gin.HandlerFunc {
	return func(c *gin.Context) { c.Next() }
}

func SafeMW() gin.HandlerFunc {
	return func(c *gin.Context) {
		defer func() { recover() }()
		c.Next()
	}
}
