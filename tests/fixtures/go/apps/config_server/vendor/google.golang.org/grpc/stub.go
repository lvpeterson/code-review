// Package grpc is a signature-only stand-in for the fixture.
package grpc

import "google.golang.org/grpc/credentials"

type ServerOption interface{ apply() }

type DialOption interface{ apply() }

type opt struct{}

func (opt) apply() {}

func Creds(c credentials.TransportCredentials) ServerOption { return opt{} }

func WithTransportCredentials(c credentials.TransportCredentials) DialOption { return opt{} }

func WithInsecure() DialOption { return opt{} }

type Server struct{}

func NewServer(opts ...ServerOption) *Server { return &Server{} }

type ClientConn struct{}

func Dial(target string, opts ...DialOption) (*ClientConn, error) { return &ClientConn{}, nil }
