//go:build !enterprise

// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

// wireStepReviewerGate installs nothing on a Community build: it carries no
// directory, so no reviewer clause can be satisfied, and a clause-bearing step
// is refused by the queue's rule (eligibility_unknown), never admitted (#4724).
// It exposes no refused-review series, as the agent's Community build does not.
func wireStepReviewerGate() {}
