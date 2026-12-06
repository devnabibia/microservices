package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

type redisRateLimitStore struct {
	client *redis.Client
}

var sharedRateLimitScript = redis.NewScript(`
local capacity = tonumber(ARGV[1])
local refill_per_second = tonumber(ARGV[2])
local ttl_ms = tonumber(ARGV[3])
local server_time = redis.call('TIME')
local now_ms = tonumber(server_time[1]) * 1000 + math.floor(tonumber(server_time[2]) / 1000)

local state = redis.call('HMGET', KEYS[1], 'tokens', 'updated_at')
local tokens = tonumber(state[1])
local updated_at = tonumber(state[2])
if tokens == nil then tokens = capacity end
if updated_at == nil then updated_at = now_ms end

local elapsed_seconds = math.max(0, now_ms - updated_at) / 1000
tokens = math.min(capacity, tokens + elapsed_seconds * refill_per_second)

local allowed = 0
if tokens >= 1 then
  tokens = tokens - 1
  allowed = 1
end

redis.call('HSET', KEYS[1], 'tokens', tokens, 'updated_at', now_ms)
redis.call('PEXPIRE', KEYS[1], ttl_ms)
return allowed
`)

func newRedisRateLimitStore(rawURL string) (*redisRateLimitStore, error) {
	options, err := redis.ParseURL(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("parse REDIS_URL: %w", err)
	}
	options.PoolSize = 20
	options.MinIdleConns = 2
	options.DialTimeout = 2 * time.Second
	options.ReadTimeout = 2 * time.Second
	options.WriteTimeout = 2 * time.Second
	options.MaxRetries = 1
	return &redisRateLimitStore{client: redis.NewClient(options)}, nil
}

func newRateLimitStoreFromEnv() (rateLimitStore, error) {
	rawURL := strings.TrimSpace(os.Getenv("REDIS_URL"))
	if rawURL == "" {
		return newLocalRateLimitStore(), nil
	}
	store, err := newRedisRateLimitStore(rawURL)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := store.Ping(ctx); err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("connect to shared rate limit store: %w", err)
	}
	return store, nil
}

func (s *redisRateLimitStore) Allow(ctx context.Context, key string, policy rateLimitPolicy) (bool, error) {
	if policy.capacity <= 0 || policy.perSec <= 0 {
		return false, errors.New("invalid rate limit policy")
	}
	digest := sha256.Sum256([]byte(key))
	redisKey := "microservices:rate-limit:v1:" + policy.name + ":" + hex.EncodeToString(digest[:])
	ttl := int64(math.Ceil(float64(policy.capacity) / policy.perSec * 2000))
	result, err := sharedRateLimitScript.Run(
		ctx,
		s.client,
		[]string{redisKey},
		policy.capacity,
		policy.perSec,
		ttl,
	).Int()
	if err != nil {
		return false, err
	}
	return result == 1, nil
}

func (s *redisRateLimitStore) Ping(ctx context.Context) error {
	return s.client.Ping(ctx).Err()
}

func (s *redisRateLimitStore) Close() error {
	return s.client.Close()
}
