// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"axonflow/platform/decision/activation"
)

// hostedModuleApprovalPack is the one place a Hosted outcome-module pack is
// marked for the Hosted module approval scope (#4742, operator decision
// 2026-11-28: Hosted has human review for payment exceptions and support
// refunds, and for nothing else).
//
// Its only callers are activePaymentExceptionPolicy and
// activeSupportRefundPolicy, after the organization and tenant's SIGNED module
// identity has loaded and proved usable. So the mark comes from the grant and
// from nothing a request carries: no header, body, context or handshake
// reaches it. Off DEPLOYMENT_MODE=community-saas the pack is returned
// unmarked, because every other posture either has the Enterprise plane
// edition (which already discharges approval_challenge) or carries no module
// pack at all. The activation applies the scope (activation.InstalledPack's
// HostedModuleApproval); this function only decides whether to ask for it.
func hostedModuleApprovalPack(p activation.InstalledPack) activation.InstalledPack {
	p.HostedModuleApproval = isCommunitySaasMode()
	return p
}
