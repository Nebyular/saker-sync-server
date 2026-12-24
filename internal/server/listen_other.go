//go:build !windows

package server

import (
	"context"
	"net"
)

func listen(ctx context.Context, addr string) (net.Listener, error) {
	return new(net.ListenConfig).Listen(ctx, "tcp", addr)
}
