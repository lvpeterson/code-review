package main

import "context"

type orderServer struct{}

func (s *orderServer) GetOrder(ctx context.Context, id string) (string, error) {
	return "order " + id, nil
}
