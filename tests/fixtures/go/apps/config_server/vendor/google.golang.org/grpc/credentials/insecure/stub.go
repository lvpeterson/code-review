// Package insecure is a signature-only stand-in for the fixture.
package insecure

import "google.golang.org/grpc/credentials"

type creds struct{}

func (creds) Info() string { return "" }

func NewCredentials() credentials.TransportCredentials { return creds{} }
