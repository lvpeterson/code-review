package main

func routes(r *gin.Engine) {
	r.GET("/inline", func(c *gin.Context) {
		go func() {
			work()
		}()
	})
	r.POST("/token", func(c *gin.Context) {
		c.AbortWithStatus(401)
	})
	r.POST("/auth/ok", func(c *gin.Context) {
		log.Println("x")
		c.AbortWithStatus(401)
	})
}
