// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package awsmp

import "fmt"

// IssuerKeyFingerprint is AWS Marketplace's licence issuer. It is sent as the
// CheckoutLicense request's KeyFingerprint, which AWS enforces, so a licence
// the buyer issued to themselves with the same SKU is never returned
// (ADR-076 §4). It is AWS's published value, not a placeholder.
const IssuerKeyFingerprint = "aws:294406891311:AWS/Marketplace:issuer-fingerprint"

// trustedProductSKUs are the AWS Marketplace product SKUs this binary accepts
// a licence for. Compiled in, never configured: a deployment cannot point the
// source at another product (AWS's own guidance: keep a list of trusted
// product codes).
//
// The one entry is the contract-priced in-VPC product (#4827 path P2) in the
// form AWS puts on a real licence: its Product ID. ADR-076 rev 5 also carried
// the ProductCode (cs1l2sug39garzq279m64wprd) until a real licence showed which
// form AWS uses; the first one (2026-12-03) carries ProductSKU
// prod-fvn53c6q4tlie, so rev 6 drops the ProductCode (#5058).
// The checkout still binds the AWS Marketplace issuer (IssuerKeyFingerprint).
// The product's seller-chosen Description.Sku is free text and is never sent.
var trustedProductSKUs = []string{"prod-fvn53c6q4tlie"}

// Tier entitlement names, as the contract dimensions will be named (the
// operator's pricing decision fixes the final API identifiers).
const (
	EntitlementStarter      = "starter_tier"
	EntitlementProfessional = "professional_tier"
	EntitlementEnterprise   = "enterprise_tier"

	// EntitlementUsage is the entitlement AWS Marketplace puts on every
	// licence it issues, Unit None. It is not counted, so any number of
	// processes may check it out at once (#5058): the running recheck uses it.
	EntitlementUsage = "AWS::Marketplace::Usage"
)

// tierNodeCeilings maps each tier entitlement to its agent-node ceiling
// (ADR-076 §2, §3: a node is an agent task).
var tierNodeCeilings = map[string]int{
	EntitlementStarter:      4,
	EntitlementProfessional: 10,
	EntitlementEnterprise:   50,
}

// NodeCeiling returns the agent-node ceiling for the entitlements AWS allowed.
// Several tiers present -> the highest. No tier present -> not entitled.
// Entitlements this build does not know are ignored, never widened.
func NodeCeiling(allowed []string) (int, error) {
	best := 0
	for _, name := range allowed {
		if n, ok := tierNodeCeilings[name]; ok && n > best {
			best = n
		}
	}
	if best == 0 {
		return 0, &Error{Class: ClassNotEntitled, Reason: "no_tier_entitlement",
			Message: fmt.Sprintf("the licence carries no AxonFlow tier entitlement (allowed: %v); %s", allowed, notEntitledHint)}
	}
	return best, nil
}

func productSKU() (string, error) {
	if len(trustedProductSKUs) == 0 {
		return "", &Error{Class: ClassConfiguration, Reason: "no_trusted_sku",
			Message: "this build trusts no AWS Marketplace product SKU yet; the AWS Marketplace licence source cannot be used with it"}
	}
	return trustedProductSKUs[0], nil
}
