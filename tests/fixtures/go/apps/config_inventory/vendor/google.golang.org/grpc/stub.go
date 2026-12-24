// Package grpc is a signature-only stand-in for the fixture.
package grpc

type Server struct{}

func NewServer() *Server { return &Server{} }
