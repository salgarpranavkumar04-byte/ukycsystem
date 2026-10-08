// Command institution-node is one institution's own environment (Phase 2B).
//
// The same binary runs once per institution, each with its own configuration:
//
//	NODE_CONFIG=mock-institutions/apex/config.json institution-node
//	NODE_CONFIG=mock-institutions/nova/config.json institution-node
//
// The configuration — written by the provisioner — names the institution's own
// database (through a DSN file holding its own role's credentials), storage
// directory, cache user and namespace, data key, mTLS identity and listen
// addresses. Nothing in it reaches another institution's environment.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"ukyc/services/api-gateway/internal/institutionnode"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	path := os.Getenv("NODE_CONFIG")
	if path == "" {
		logger.Error("NODE_CONFIG is required")
		os.Exit(2)
	}
	cfg, err := institutionnode.LoadConfig(path)
	if err != nil {
		logger.Error("config", "error", err.Error())
		os.Exit(1)
	}
	node, err := institutionnode.Open(context.Background(), cfg)
	if err != nil {
		logger.Error("open", "error", err.Error())
		os.Exit(1)
	}
	defer node.Close()
	l, err := node.Serve()
	if err != nil {
		logger.Error("serve", "error", err.Error())
		os.Exit(1)
	}
	logger.Info("institution node started", "institution_id", cfg.InstitutionID.String(), "node_id", cfg.NodeID,
		"data", l.DataAddr, "app", l.AppAddr)
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	l.Close()
	logger.Info("institution node stopped")
}
