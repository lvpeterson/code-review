package main

import (
	"google.golang.org/grpc"

	"example.test/grpcsvc/orders"
)

func main() {
	s := grpc.NewServer(grpc.UnaryInterceptor(authInterceptor))
	orders.Register(s, &orderServer{})
}
