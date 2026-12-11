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

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/state"
)

const stateKeyA2ATasks = "a2a_tasks"

// PersistA2ATasksLocked writes the bounded, sanitized A2A task slice into
// durable session state. Callers must hold the per-session turn lock (for
// example, inside RunTurn hooks).
func (c *Coordinator) PersistA2ATasksLocked(ctx context.Context, sessionID string, tasks any) error {
	return c.updateSessionState(ctx, sessionID, map[string]any{
		stateKeyA2ATasks: tasks,
	})
}

// CancelSessionTask serializes an A2A CancelTask mutation against the session's
// turn lock, verifies session ownership, clears any persisted pending plan,
// invokes buildTasks with the fresh session snapshot, and persists the updated
// A2A tasks atomically (Q-1, D-4, D-9).
func (c *Coordinator) CancelSessionTask(
	ctx context.Context,
	sessionID string,
	caller auth.CallerIdentity,
	buildTasks func(sess state.Session) (any, error),
) error {
	releaseTurn, err := c.AcquireSessionTurn(ctx, sessionID)
	if err != nil {
		return &Error{Code: "canceled", Kind: KindInternal, Message: "canceled while waiting for active turn on session", Err: err}
	}
	defer releaseTurn()

	sess, err := c.GetSessionMetadata(ctx, sessionID, caller)
	if err != nil {
		return err
	}
	if err := c.ClearPendingPlan(ctx, sessionID); err != nil {
		return &Error{Code: "state_error", Kind: KindInternal, Message: "failed to clear pending plan during task cancellation", Err: err}
	}
	tasks, err := buildTasks(sess)
	if err != nil {
		return err
	}
	return c.updateSessionState(ctx, sessionID, map[string]any{
		stateKeyA2ATasks: tasks,
	})
}
