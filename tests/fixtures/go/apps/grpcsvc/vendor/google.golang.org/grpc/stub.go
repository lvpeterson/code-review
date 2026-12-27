package grpc

import "context"

type UnaryServerInfo struct {
	Server     any
	FullMethod string
}

type UnaryHandler func(ctx context.Context, req any) (any, error)

type UnaryServerInterceptor func(ctx context.Context, req any, info *UnaryServerInfo, handler UnaryHandler) (any, error)

type ServerOption interface{ apply() }

type funcOption struct{}

func (funcOption) apply() {}

func UnaryInterceptor(i UnaryServerInterceptor) ServerOption { return funcOption{} }

type ServiceDesc struct {
	ServiceName string
	HandlerType any
}

type Server struct{}

func NewServer(opt ...ServerOption) *Server { return &Server{} }

func (s *Server) RegisterService(sd *ServiceDesc, ss any) {}

type ServerStream interface {
	SendMsg(m any) error
	RecvMsg(m any) error
}

type StreamServerInfo struct {
	FullMethod string
}

type StreamHandler func(srv any, stream ServerStream) error

type StreamServerInterceptor func(srv any, ss ServerStream, info *StreamServerInfo, handler StreamHandler) error

func StreamInterceptor(i StreamServerInterceptor) ServerOption { return funcOption{} }

func ChainUnaryInterceptor(i ...UnaryServerInterceptor) ServerOption { return funcOption{} }

func ChainStreamInterceptor(i ...StreamServerInterceptor) ServerOption { return funcOption{} }

type ServiceRegistrar interface {
	RegisterService(desc *ServiceDesc, impl any)
}
