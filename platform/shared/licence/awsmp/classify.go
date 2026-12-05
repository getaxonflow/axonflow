// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package awsmp

import (
	"fmt"
	"strings"
)

// Class is what an outcome of a License Manager or STS call means for the
// licence, independent of which exception AWS named (ADR-076 §8).
type Class string

const (
	// ClassNotEntitled: AWS answered, and this account holds no entitlement for
	// the product. At boot this refuses; while running it starts the lapse.
	ClassNotEntitled Class = "not_entitled"
	// ClassUnreachable: no answer that says anything about the entitlement -
	// throttling, a server error, the network, TLS. Never a refusal on its own.
	ClassUnreachable Class = "unreachable"
	// ClassConfiguration: the deployment is wired wrongly (IAM, Region, input).
	// Refuses at boot with a message naming the fix; logged while running.
	ClassConfiguration Class = "configuration"
	// ClassTierHeld: at boot, the tier unit (a Count entitlement, MaxCount 1)
	// stayed held past the contention window while the licence's uncounted
	// Usage entitlement answered: the licence is live and another process of
	// the deployment holds the unit (#5058), typically one that died between
	// checkout and check-in. Refuses boot, and is never a lapse: the Portal
	// does not take its lapsed read-only carve-out on it.
	ClassTierHeld Class = "tier_held"
)

// Error is every failure this package returns. Reason is a stable machine
// token for logs and metrics; Message is for the operator.
type Error struct {
	Class   Class
	Reason  string
	Message string
	// AWSType is the exception name AWS returned, when there was one.
	AWSType string
}

func (e *Error) Error() string {
	if e.AWSType != "" {
		return fmt.Sprintf("aws-marketplace licence (%s, %s): %s", e.Class, e.AWSType, e.Message)
	}
	return fmt.Sprintf("aws-marketplace licence (%s, %s): %s", e.Class, e.Reason, e.Message)
}

// classifyAWSError maps an AWS JSON/query protocol exception name onto a Class.
// The name may arrive namespaced ("com.amazonaws.licensemanager#Foo") or bare.
//
// Unknown names are UNREACHABLE, not NOT-ENTITLED: an exception we have never
// seen says nothing about the contract, and treating it as a refusal would turn
// an AWS API change into a buyer outage. A real loss of entitlement surfaces as
// one of the named classes below on the next checkout.
func classifyAWSError(awsType string, httpStatus int) Class {
	switch awsErrorName(awsType) {
	case "NoEntitlementsAllowedException", "ResourceNotFoundException",
		"AccessDeniedException", "EntitlementNotAllowedException":
		return ClassNotEntitled
	case "RateLimitExceededException", "ServerInternalException",
		"Throttling", "ThrottlingException", "RequestLimitExceeded",
		"ServiceUnavailable", "ServiceUnavailableException", "InternalFailure",
		// Expired task credentials are rotated by ECS; a later call succeeds.
		"ExpiredToken", "ExpiredTokenException":
		return ClassUnreachable
	case "AuthorizationException", "RedirectException", "ValidationException",
		"InvalidParameterValueException", "UnsupportedDigitalSignatureMethodException",
		"UnrecognizedClientException", "InvalidClientTokenId", "SignatureDoesNotMatch",
		"IncompleteSignature", "MissingAuthenticationToken":
		return ClassConfiguration
	}
	_ = httpStatus // every unnamed answer, 4xx or 5xx, is unreachable: see above
	return ClassUnreachable
}

// awsErrorName is the bare exception name: AWS may namespace it
// ("com.amazonaws.licensemanager#Foo") or append ":<url>".
func awsErrorName(awsType string) string {
	name := awsType
	if i := strings.LastIndex(name, "#"); i >= 0 {
		name = name[i+1:]
	}
	if i := strings.Index(name, ":"); i >= 0 {
		name = name[:i]
	}
	return name
}

// notEntitledHint is the boot-refusal remedy (ADR-076 §7).
const notEntitledHint = "subscribe to AxonFlow on AWS Marketplace; if the subscription is held by another " +
	"account in your AWS Organization, distribute its licence grant to this account in AWS License Manager"
