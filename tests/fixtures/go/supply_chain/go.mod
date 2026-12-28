module example.test/supply

go 1.19

require (
	github.com/dgrijalva/jwt-go v3.2.0+incompatible
	github.com/gin-gonic/gin v1.10.0
	example.test/internal/lib v1.0.0
)

replace example.test/internal/lib => github.com/example-fork/lib v1.0.1
