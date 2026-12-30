// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// gate_module is an out-of-process module binary for the factory's replacement
// tests. Get answers "pid: <process id>". When the resource ID is a TCP
// address, Get first connects to it and waits for one byte, so that a test
// decides how long the call runs.
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"

	proto "github.com/cfgis/cfgms/api/proto/modules"
	"github.com/cfgis/cfgms/pkg/modules/contract"
	"google.golang.org/grpc"
)

type server struct {
	proto.UnimplementedModuleServiceServer
	srv *grpc.Server
}

func (s *server) Handshake(_ context.Context, _ *proto.HandshakeRequest) (*proto.HandshakeResponse, error) {
	return &proto.HandshakeResponse{Capabilities: []string{"yaml"}}, nil
}

func (s *server) Get(ctx context.Context, req *proto.GetRequest) (*proto.GetResponse, error) {
	if strings.HasPrefix(req.GetResourceId(), "127.0.0.1:") {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", req.GetResourceId())
		if err != nil {
			return nil, err
		}
		defer func() { _ = conn.Close() }()
		if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
			return nil, err
		}
	}
	return &proto.GetResponse{ConfigData: fmt.Sprintf("pid: %d\n", os.Getpid())}, nil
}

func (s *server) Shutdown(_ context.Context, _ *proto.ShutdownRequest) (*proto.ShutdownResponse, error) {
	go s.srv.GracefulStop()
	return &proto.ShutdownResponse{}, nil
}

func main() {
	socketPath := os.Getenv("CFGMS_MODULE_SOCKET")
	if socketPath == "" {
		log.Fatal("gate_module: CFGMS_MODULE_SOCKET environment variable is required")
	}
	lis, err := contract.Listen(socketPath)
	if err != nil {
		log.Fatalf("gate_module: failed to listen: %v", err)
	}
	srv := grpc.NewServer()
	proto.RegisterModuleServiceServer(srv, &server{srv: srv})
	if err := srv.Serve(lis); err != nil {
		log.Fatalf("gate_module: gRPC server exited with error: %v", err)
	}
}
