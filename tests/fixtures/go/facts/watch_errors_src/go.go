package main

func h1(c *gin.Context) {
	go func() {
		work()
	}()
}

func h2(c *gin.Context) {
	go func() {
		defer func() { _ = recover() }()
		work()
	}()
}

func h3(c *gin.Context) {
	go worker()
}

func worker() {
	defer func() { recover() }()
	work()
}

func h4(c *gin.Context) {
	go plain()
}

func plain() {
	work()
}

func h5(c *gin.Context) {
	go lib.Do()
}

func h6(c *gin.Context) {
	// go func() { work() }()
	s := "go func() { work() }()"
	_ = s
}

func h7(c *gin.Context) {
	go func() {
		defer guard()
		work()
	}()
}

func guard() {
	if r := recover(); r != nil {
	}
}

func h8(c *gin.Context) {
	go func() {
		defer lib.Guard()
		work()
	}()
}

func background() {
	go func() {
		work()
	}()
}

func h9(c *gin.Context) {
	go http.Get("x")
}
