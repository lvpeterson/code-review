// Package httpSwagger is a signature-only stand-in for the fixture.
package httpSwagger

import "net/http"

func Handler() http.HandlerFunc { return func(http.ResponseWriter, *http.Request) {} }
