// Package orders stands in for generated service registration code.
package orders

import "google.golang.org/grpc"

var serviceDesc = grpc.ServiceDesc{ServiceName: "example.orders.Orders"}

func Register(s *grpc.Server, impl any) {
	s.RegisterService(&serviceDesc, impl)
}
