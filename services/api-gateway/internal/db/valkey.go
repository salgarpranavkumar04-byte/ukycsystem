package db

import (
	"context"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

type ValkeyClient struct {
	Client *redis.Client
}

func NewValkeyClient(ctx context.Context, addr string) (*ValkeyClient, error) {
	client := redis.NewClient(&redis.Options{
		Addr:         addr,
		PoolSize:     10,
		MinIdleConns: 2,
		DialTimeout:  5 * time.Second,
		ReadTimeout:  3 * time.Second,
		WriteTimeout: 3 * time.Second,
	})

	if err := client.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("failed to connect to valkey: %w", err)
	}

	return &ValkeyClient{Client: client}, nil
}

func (c *ValkeyClient) Ping(ctx context.Context) error {
	if c.Client == nil {
		return fmt.Errorf("valkey client is not initialized")
	}
	return c.Client.Ping(ctx).Err()
}

func (c *ValkeyClient) Close() error {
	if c.Client != nil {
		return c.Client.Close()
	}
	return nil
}
