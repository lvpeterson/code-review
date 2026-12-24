package main

import (
	"net"

	"github.com/gin-gonic/gin"
	"github.com/labstack/echo/v4"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func main() {
	gin.SetMode(gin.ReleaseMode)
	_ = gin.New()
	e := echo.New()
	e.Debug = true
	lis, _ := net.Listen("tcp", ":50051")
	_ = lis
	_ = grpc.NewServer()
	_, _ = grpc.Dial("10.0.0.5:50051", grpc.WithTransportCredentials(insecure.NewCredentials()))
}
