package main

import (
	"bytes"
	"crypto/subtle"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
	jwtlib "github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/securecookie"
	"github.com/gorilla/sessions"
)

var signingKey = []byte(os.Getenv("JWT_KEY"))

func main() {
	r := gin.Default()
	r.GET("/me", me)
	_ = r.Run(":8080")
}

func cookies(w http.ResponseWriter, c *gin.Context, f *fiber.Ctx) {
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: "v"})
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: "v", Secure: true, HttpOnly: true})
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: "v", Secure: false, HttpOnly: true, SameSite: http.SameSiteNoneMode})
	secure := os.Getenv("SECURE") == "1"
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: "v", Secure: secure, HttpOnly: true})
	c.SetCookie("sid", "v", 60, "/", "", false, true)
	c.SetCookie("sid", "v", 60, "/", "", true, true)
	f.Cookie(&fiber.Cookie{Name: "sid", Value: "v", HTTPOnly: true})
	ck := &http.Cookie{Name: "sid", Value: "v", Secure: true, HttpOnly: true}
	ck.Secure = false
	http.SetCookie(w, ck)
	_ = &sessions.Options{Path: "/", MaxAge: 3600}
	_ = &sessions.Options{Path: "/", Secure: true, HttpOnly: true}
}

func stores() {
	_ = sessions.NewCookieStore([]byte("fx-sess-key-0001"))
	_ = sessions.NewCookieStore([]byte(os.Getenv("A")), []byte(os.Getenv("B")))
	_ = sessions.NewCookieStore([]byte(os.Getenv("A")))
	_ = securecookie.New([]byte("fx-hash-key-0001"), nil)
	_ = securecookie.New([]byte(os.Getenv("A")), []byte(os.Getenv("B")))
}

func compare(token, expected string, apiKey, got []byte, password string) bool {
	if token == "" || password == "" {
		return false
	}
	_ = subtle.ConstantTimeCompare(apiKey, got) == 1
	_ = bytes.Equal(apiKey, got)
	_ = strings.Compare(token, expected)
	return token == expected
}

func parse(s string) {
	_, _ = jwtlib.Parse(s, func(t *jwtlib.Token) (interface{}, error) {
		return signingKey, nil
	})
	_, _ = jwtlib.Parse(s, func(t *jwtlib.Token) (interface{}, error) {
		if _, ok := t.Method.(interface{ Alg() string }); !ok {
			return nil, nil
		}
		return signingKey, nil
	})
	_, _ = jwtlib.Parse(s, func(t *jwtlib.Token) (interface{}, error) { return signingKey, nil },
		jwtlib.WithValidMethods([]string{"HS256"}))
	_, _ = jwtlib.ParseWithClaims(s, jwtlib.MapClaims{}, keyFunc)
}

func keyFunc(t *jwtlib.Token) (interface{}, error) { return signingKey, nil }

func me(c *gin.Context) {
	_, _, _ = jwtlib.NewParser().ParseUnverified(c.GetHeader("X"), jwtlib.MapClaims{})
}

func noneAlg() {
	t := jwtlib.NewWithClaims(jwtlib.SigningMethodHS256, jwtlib.MapClaims{"sub": "u"})
	_, _ = t.SignedString(jwtlib.UnsafeAllowNoneSignatureType)
}

func mint() {
	_ = jwtlib.NewParser()
	_ = jwtlib.NewParser(jwtlib.WithExpirationRequired())
	_ = jwtlib.NewWithClaims(jwtlib.SigningMethodHS256, jwtlib.RegisteredClaims{Subject: "u"})
	_ = time.Now().Add(time.Hour * 24 * 365)
	_ = time.Now().Add(time.Hour)
}
