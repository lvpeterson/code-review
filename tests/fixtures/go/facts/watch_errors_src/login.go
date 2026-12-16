package main

func Login(c *gin.Context) {
	if bad(c) {
		c.AbortWithStatus(401)
		return
	}
}

func LoginLogged(c *gin.Context) {
	if bad(c) {
		log.Println("login failed")
		c.AbortWithStatus(http.StatusUnauthorized)
	}
}

func ListUsers(c *gin.Context) {
	c.AbortWithStatus(403)
}

func SignInHandler(c *gin.Context) {
	c.JSON(http.StatusForbidden, nil)
}

func Refresh(c *gin.Context) {
	c.JSON(200, nil)
}

func Check(c *gin.Context) {
	deny(c)
}
