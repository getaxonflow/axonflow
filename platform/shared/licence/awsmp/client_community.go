// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

//go:build !enterprise

package awsmp

import "context"

// Client is the Community stub: the AWS Marketplace licence source is an
// Enterprise capability, and Activate already refuses it on a Community build.
type Client struct{}

// NewClient always refuses on a Community build.
func NewClient(context.Context, Env) (*Client, error) {
	return nil, &Error{Class: ClassConfiguration, Reason: "community_build",
		Message: "the AWS Marketplace licence source requires the Enterprise build"}
}

// Runtime is the Community stub; Boot never returns one.
type Runtime struct {
	Licence struct{ MaxNodes int }
	OrgID   string
}

// Snapshot is never reached on a Community build.
func (r *Runtime) Snapshot() Snapshot { return Snapshot{} }

// Run is never reached on a Community build.
func (r *Runtime) Run(context.Context) {}

// Stop is never reached on a Community build.
func (r *Runtime) Stop(context.Context) {}

// Boot on a Community build: inactive unless the source is requested, which
// Activate refuses (the AWS Marketplace source needs the Enterprise build).
func Boot(_ context.Context, env Env) (*Runtime, error) {
	if _, err := Activate(env, false); err != nil {
		return nil, err
	}
	return nil, nil
}

// TaskIdentity is never used on a Community build.
func TaskIdentity(context.Context, Env) (string, error) {
	return "", &Error{Class: ClassConfiguration, Reason: "community_build", Message: "the AWS Marketplace licence source requires the Enterprise build"}
}

// ReadModules is never reached on a Community build.
func (r *Runtime) ReadModules(context.Context) (*ModuleEntitlements, error) {
	return nil, &Error{Class: ClassConfiguration, Reason: "community_build", Message: "the AWS Marketplace licence source requires the Enterprise build"}
}

// Lapsed is never reached on a Community build.
func (r *Runtime) Lapsed() bool { return false }
