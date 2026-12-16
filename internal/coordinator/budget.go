// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package coordinator

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
)

type turnBudget struct {
	timeout       time.Duration
	maxToolCalls  int
	maxTokens     int
	toolCalls     atomic.Int32
	execToolCalls atomic.Int32
	reason        atomic.Value // string
	cancel        context.CancelFunc

	timerMu  sync.Mutex
	timer    *time.Timer
	deadline time.Time
	armed    bool
	stopped  bool

	usageMu       sync.Mutex
	hasBaseline   bool
	usageBaseline int64
}

func (c *Coordinator) startTurnBudget(parent context.Context) (context.Context, *turnBudget, func()) {
	timeout := c.deps.TurnTimeout
	if timeout <= 0 {
		timeout = DefaultTurnTimeout
	}
	ctx, cancel := context.WithCancel(parent)
	b := &turnBudget{
		timeout:      timeout,
		maxToolCalls: c.deps.MaxToolCallsPerTurn,
		maxTokens:    c.deps.MaxTokensPerTurn,
		cancel:       cancel,
	}
	stop := func() {
		b.timerMu.Lock()
		b.stopped = true
		if b.timer != nil {
			b.timer.Stop()
		}
		b.timerMu.Unlock()
		cancel()
	}
	return ctx, b, stop
}

func (b *turnBudget) armTimeout() {
	if b == nil || b.timeout <= 0 {
		return
	}
	b.timerMu.Lock()
	defer b.timerMu.Unlock()
	if b.armed || b.stopped {
		return
	}
	b.armed = true
	b.deadline = time.Now().Add(b.timeout)
	b.timer = time.AfterFunc(b.timeout, func() {
		b.setReason(fmt.Sprintf("turn exceeded turn_timeout budget (%s)", b.timeout))
		b.cancel()
	})
}

func (b *turnBudget) deadlineApproaching(ctx context.Context, margin time.Duration) bool {
	if deadlineApproaching(ctx, margin) {
		return true
	}
	if b == nil {
		return false
	}
	b.timerMu.Lock()
	d := b.deadline
	b.timerMu.Unlock()
	if d.IsZero() {
		return false
	}
	return time.Until(d) < margin
}

func (b *turnBudget) allowToolExecution() error {
	if b == nil || b.maxToolCalls <= 0 {
		return nil
	}
	n := int(b.execToolCalls.Add(1))
	if n > b.maxToolCalls {
		msg := fmt.Sprintf("turn exceeded max_tool_calls_per_turn budget (%d)", b.maxToolCalls)
		b.setReason(msg)
		b.cancel()
		return errors.New(msg)
	}
	return nil
}

// recordUsageUpdate compares per-turn context-window growth against maxTokens
// rather than raw cumulative session occupancy (B-3). The first update on a
// cold turn sets the baseline; subsequent growth exceeding maxTokens cancels
// the turn mid-flight. Authoritative per-turn totalTokens is also checked by
// checkTokens at turn completion.
func (b *turnBudget) recordUsageUpdate(used, _ int64) {
	if b == nil || b.maxTokens <= 0 || used <= 0 {
		return
	}
	b.usageMu.Lock()
	if !b.hasBaseline {
		b.usageBaseline = used
		b.hasBaseline = true
		b.usageMu.Unlock()
		return
	}
	delta := used - b.usageBaseline
	b.usageMu.Unlock()
	if delta > int64(b.maxTokens) {
		b.setReason(fmt.Sprintf("turn exceeded max_tokens_per_turn budget (%d > %d)", delta, b.maxTokens))
		b.cancel()
	}
}

func (b *turnBudget) recordToolCall() bool {
	if b == nil || b.maxToolCalls <= 0 {
		return false
	}
	n := int(b.toolCalls.Add(1))
	if n > b.maxToolCalls {
		b.setReason(fmt.Sprintf("turn exceeded max_tool_calls_per_turn budget (%d)", b.maxToolCalls))
		b.cancel()
		return true
	}
	return false
}

func (b *turnBudget) setReason(msg string) {
	if b == nil || msg == "" {
		return
	}
	if existing, _ := b.reason.Load().(string); existing == "" {
		b.reason.Store(msg)
	}
}

func (b *turnBudget) exceededReason(parent context.Context, err error) (string, bool) {
	if b == nil {
		return "", false
	}
	if r, _ := b.reason.Load().(string); r != "" {
		return r, true
	}
	if err != nil && errors.Is(err, context.DeadlineExceeded) && parent.Err() == nil {
		return fmt.Sprintf("turn exceeded turn_timeout budget (%s)", b.timeout), true
	}
	return "", false
}

func (b *turnBudget) checkTokens(usage brain.TokenUsage) (string, bool) {
	if b == nil || b.maxTokens <= 0 {
		return "", false
	}
	total := usage.TotalTokens
	if total <= 0 {
		total = usage.InputTokens + usage.OutputTokens + usage.ThoughtTokens + usage.CachedReadTokens + usage.CachedWriteTokens
	}
	if total > int64(b.maxTokens) {
		msg := fmt.Sprintf("turn exceeded max_tokens_per_turn budget (%d > %d)", total, b.maxTokens)
		b.setReason(msg)
		return msg, true
	}
	return "", false
}
