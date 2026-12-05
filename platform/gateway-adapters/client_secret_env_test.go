// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package gatewayadapters

import "testing"

func TestClientSecretFromEnv(t *testing.T) {
	t.Setenv("AXONFLOW_LICENSE_KEY", "")
	t.Setenv("AXONFLOW_CLIENT_API_KEY", "axon_k")
	if got := clientSecretFromEnv(); got != "axon_k" {
		t.Fatalf("Marketplace deployment: %q; want the API key", got)
	}
	t.Setenv("AXONFLOW_LICENSE_KEY", "AXON-lic")
	if got := clientSecretFromEnv(); got != "AXON-lic" {
		t.Fatalf("key-licensed deployment: %q; want the licence key", got)
	}
}
