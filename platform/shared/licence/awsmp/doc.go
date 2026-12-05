// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

// Package awsmp is the AWS Marketplace licence source (ADR-076): an in-VPC
// deployment bought through an AWS Marketplace contract reads its entitlement
// from the buyer's own AWS License Manager instead of an AxonFlow-signed key.
//
// This package is the library half (ADR-076 PR E1a). It decides WHETHER the
// source is active for a process, WHICH organization the deployment is, talks
// to License Manager and STS over a transport the deployment cannot redirect,
// classifies the answers, maps an entitlement onto a node ceiling, and runs the
// lapse state machine. Wiring it into the agent, orchestrator and portal is a
// later PR (E1c); client credentials are E1b.
//
// # THE ONE PROPERTY EVERYTHING HERE PROTECTS
//
// A deployment must not be able to grant itself an entitlement by pointing this
// code at something other than AWS. The default AWS SDK configuration honours
// AWS_ENDPOINT_URL*, a shared-config endpoint_url and AWS_CA_BUNDLE; Go's
// crypto/x509 honours SSL_CERT_FILE and SSL_CERT_DIR; the image's trust store
// can be mounted over or rebuilt; and the Region comes from AWS_REGION. Every
// one of those is task-definition or image input. So:
//
//   - no SDK service client is used: the three calls are hand-signed SigV4
//     requests built here;
//   - the host is built ONLY from a Region that passes a strict grammar AND is
//     in the compiled-in listing allowlist (regions.go) - the decisive control,
//     because Amazon's public certificate service issues certificates on the
//     same roots for anyone's domain;
//   - the TLS root pool is compiled into the binary (roots.go) and the system
//     pool is never consulted;
//   - the issuer is enforced by the request's KeyFingerprint and the product by
//     a compiled-in SKU list.
//
// What no client-side check can stop - a rebuilt binary, one real contract used
// by many deployments, a ~17-day tail from blocking egress before cancellation -
// is stated in ADR-076 §4 "What remains" and is a contract matter.
package awsmp
