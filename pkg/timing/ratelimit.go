package timing

import (
	"context"
	"sync"
	"time"
)

type RateLimiter struct {
	rate         int
	interval     time.Duration
	tokens       chan struct{}
	mu           sync.Mutex
	ctx          context.Context
	cancel       context.CancelFunc
	lastSendTime time.Time
	scanDelay    time.Duration
}

func NewRateLimiter(packetsPerSecond int, scanDelay time.Duration) *RateLimiter {
	ctx, cancel := context.WithCancel(context.Background())
	rl := &RateLimiter{
		rate:      packetsPerSecond,
		interval:  time.Second / time.Duration(packetsPerSecond),
		tokens:    make(chan struct{}, packetsPerSecond),
		ctx:       ctx,
		cancel:    cancel,
		scanDelay: scanDelay,
	}

	for i := 0; i < packetsPerSecond; i++ {
		rl.tokens <- struct{}{}
	}

	go rl.refill()

	return rl
}

func (rl *RateLimiter) refill() {
	ticker := time.NewTicker(rl.interval)
	defer ticker.Stop()

	for {
		select {
		case <-rl.ctx.Done():
			return
		case <-ticker.C:
			select {
			case rl.tokens <- struct{}{}:
			default:
			}
		}
	}
}

func (rl *RateLimiter) Wait() {
	<-rl.tokens

	rl.mu.Lock()
	defer rl.mu.Unlock()

	if rl.scanDelay > 0 {
		elapsed := time.Since(rl.lastSendTime)
		if elapsed < rl.scanDelay {
			time.Sleep(rl.scanDelay - elapsed)
		}
	}

	rl.lastSendTime = time.Now()
}

func (rl *RateLimiter) SetRate(packetsPerSecond int) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	rl.rate = packetsPerSecond
	rl.interval = time.Second / time.Duration(packetsPerSecond)
}

func (rl *RateLimiter) Close() {
	rl.cancel()
}

type AdaptiveTimeout struct {
	current time.Duration
	min     time.Duration
	max     time.Duration
	mu      sync.Mutex
}

func NewAdaptiveTimeout(initial, min, max time.Duration) *AdaptiveTimeout {
	return &AdaptiveTimeout{
		current: initial,
		min:     min,
		max:     max,
	}
}

func (at *AdaptiveTimeout) Get() time.Duration {
	at.mu.Lock()
	defer at.mu.Unlock()
	return at.current
}

func (at *AdaptiveTimeout) Increase() {
	at.mu.Lock()
	defer at.mu.Unlock()

	at.current = time.Duration(float64(at.current) * 1.5)
	if at.current > at.max {
		at.current = at.max
	}
}

func (at *AdaptiveTimeout) Decrease() {
	at.mu.Lock()
	defer at.mu.Unlock()

	at.current = time.Duration(float64(at.current) * 0.75)
	if at.current < at.min {
		at.current = at.min
	}
}

func (at *AdaptiveTimeout) Reset() {
	at.mu.Lock()
	defer at.mu.Unlock()

	at.current = (at.min + at.max) / 2
}
