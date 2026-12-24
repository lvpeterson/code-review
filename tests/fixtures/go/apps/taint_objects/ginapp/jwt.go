package ginapp

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"

	"example.test/taint_objects/models"
)

func keyFn(t *jwt.Token) (interface{}, error) { return []byte("fixture-key"), nil }

// JWTVerified takes the owner from claims whose parse is checked before use.
func (s *Server) JWTVerified(c *gin.Context) {
	claims := jwt.MapClaims{}
	tok, err := jwt.ParseWithClaims(c.GetHeader("X-Token"), claims, keyFn)
	if err != nil || !tok.Valid {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	uid, _ := claims["sub"].(string)
	var u models.User
	s.DB.First(&u, c.Param("id"))
	if u.OwnerID != uid {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	c.JSON(http.StatusOK, u)
}

// JWTNoCheck compares with claims of a parse whose result is never checked.
func (s *Server) JWTNoCheck(c *gin.Context) {
	claims := jwt.MapClaims{}
	_, _ = jwt.ParseWithClaims(c.GetHeader("X-Token"), claims, keyFn)
	uid, _ := claims["sub"].(string)
	var u models.User
	s.DB.First(&u, c.Param("id"))
	if u.OwnerID != uid {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	c.JSON(http.StatusOK, u)
}

// JWTUnverified compares with claims that were never verified.
func (s *Server) JWTUnverified(c *gin.Context) {
	claims := jwt.MapClaims{}
	_, _, err := jwt.ParseUnverified(c.GetHeader("X-Token"), claims)
	if err != nil {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	uid, _ := claims["sub"].(string)
	var u models.User
	s.DB.First(&u, c.Param("id"))
	if u.OwnerID != uid {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	c.JSON(http.StatusOK, u)
}
