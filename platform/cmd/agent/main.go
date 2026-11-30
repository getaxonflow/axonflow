// Copyright 2025 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

// Package main is the entry point for the AxonFlow Agent service.
//
// The Agent is a sub-10ms policy enforcement gateway that:
// - Evaluates governance policies for AI requests
// - Routes approved requests to the Orchestrator
// - Provides comprehensive audit logging
// - Handles authentication and rate limiting
//
// Usage:
//
//	./agent
//	./agent mask-audit-prompts [--apply --operator <name>]   (#4710; see agent/audit_prompt_masking.go)
//
// Environment Variables:
//
//	PORT - HTTP server port (default: 8080)
//	ORCHESTRATOR_URL - URL of the Orchestrator service
//	DATABASE_URL - PostgreSQL connection string
//	JWT_SECRET - Secret for JWT token validation
//
// For more information, see https://docs.getaxonflow.com
package main

import (
	"os"

	"axonflow/platform/agent"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == agent.MaskAuditPromptsCommand {
		os.Exit(agent.RunMaskAuditPromptsCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	agent.Run()
}
