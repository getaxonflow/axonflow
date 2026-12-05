// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package awsmp

import (
	"fmt"
	"strings"

	"axonflow/platform/shared/deploymode"
)

// Environment variables this package reads. Every read goes through an Env so
// the decision is testable without touching the process environment.
const (
	// EnvLicenseSource selects the licence source. The only value this package
	// acts on is SourceAWSMarketplace; anything else leaves the key source.
	EnvLicenseSource = "AXONFLOW_LICENSE_SOURCE"
	// SourceAWSMarketplace is the value that selects this package.
	SourceAWSMarketplace = "aws-marketplace"

	envLicenseKey     = "AXONFLOW_LICENSE_KEY"
	envDeploymentMode = "DEPLOYMENT_MODE"
	envOrgID          = "ORG_ID"
)

// DevOrgSentinel is the organization id getDeploymentOrgID() returns when
// ORG_ID is unset (platform/agent/run.go). A Marketplace deployment must never
// land under it: data stamped with it is forward-only (ADR-076 §1a, R3 N2-a).
const DevOrgSentinel = "local-dev-org"

// Env reads one environment variable. os.Getenv satisfies it.
type Env func(string) string

// Decision is the outcome of Activate.
type Decision struct {
	// Active reports whether this process uses the AWS Marketplace source.
	Active bool
	// OrgID is the deployment's organization when Active.
	OrgID string
	// Why explains an inactive decision for the boot log.
	Why string
}

// Activate decides, from the environment alone, whether this process uses the
// AWS Marketplace licence source (ADR-076 §1). It is a pure function of env and
// of whether this is an Enterprise build.
//
// The source is active only when ALL hold:
//   - this is an Enterprise build;
//   - AXONFLOW_LICENSE_SOURCE=aws-marketplace (exactly);
//   - DEPLOYMENT_MODE resolves to an in-vpc-* mode;
//   - the process is not in the community posture and not declaring a licence
//     transition (AXONFLOW_LICENCE_TRANSITION) - the documented exit to
//     Community after a lapse must boot, not refuse (ADR-076 §7);
//   - AXONFLOW_LICENSE_KEY is empty.
//
// These are boot refusals rather than "inactive", because each is a deployment
// that asked for the Marketplace source and cannot honour it:
//   - an unrecognised DEPLOYMENT_MODE (a recognised non-in-VPC mode is ignored);
//   - a Community build;
//   - a key AND the Marketplace source: one licence authority per process;
//   - the Marketplace source with an unset, blank or sentinel ORG_ID.
func Activate(env Env, enterpriseBuild bool) (Decision, error) {
	if env(EnvLicenseSource) != SourceAWSMarketplace {
		return Decision{Why: "AXONFLOW_LICENSE_SOURCE is not aws-marketplace"}, nil
	}
	rawMode := env(envDeploymentMode)
	if deploymode.IsCommunityPosture(rawMode) || deploymode.IsLicenceTransition(env(deploymode.EnvLicenceTransition)) {
		return Decision{Why: "community posture or licence transition: the AWS Marketplace source is ignored and the process runs as Community"}, nil
	}
	mode, recognised := deploymode.Resolve(rawMode)
	if !recognised {
		// The deployment asked for the Marketplace source and mis-wired the
		// mode. Falling back to the key path with no key would silently
		// degrade a paying buyer; refuse loudly instead.
		return Decision{}, &Error{Class: ClassConfiguration, Reason: "deployment_mode_unrecognised",
			Message: fmt.Sprintf("DEPLOYMENT_MODE %q is not a recognised mode; AXONFLOW_LICENSE_SOURCE=aws-marketplace needs an in-vpc-* mode", rawMode)}
	}
	if !strings.HasPrefix(mode, "in-vpc-") {
		return Decision{Why: fmt.Sprintf("DEPLOYMENT_MODE %q is not an in-vpc mode: the AWS Marketplace source applies only to in-VPC deployments", rawMode)}, nil
	}
	if !enterpriseBuild {
		return Decision{}, &Error{Class: ClassConfiguration, Reason: "community_build",
			Message: "AXONFLOW_LICENSE_SOURCE=aws-marketplace requires the Enterprise build; this is a Community build"}
	}
	if env(envLicenseKey) != "" {
		return Decision{}, &Error{Class: ClassConfiguration, Reason: "two_licence_sources",
			Message: "AXONFLOW_LICENSE_KEY and AXONFLOW_LICENSE_SOURCE=aws-marketplace are both set; a process has exactly one licence authority - remove one"}
	}
	org, err := OrgID(env)
	if err != nil {
		return Decision{}, err
	}
	return Decision{Active: true, OrgID: org}, nil
}

// OrgID returns the deployment's organization for the Marketplace source from
// the RAW ORG_ID. It never falls back: unset, blank-after-trim, or the dev
// sentinel is a refusal (ADR-076 §1a).
func OrgID(env Env) (string, error) {
	raw := env(envOrgID)
	switch {
	case strings.TrimSpace(raw) == "":
		return "", &Error{Class: ClassConfiguration, Reason: "org_id_unset",
			Message: "ORG_ID is not set; an AWS Marketplace deployment takes its organization from the stack (OrganizationID, or mp-<stack id>) and refuses to start without it"}
	case raw != strings.TrimSpace(raw):
		return "", &Error{Class: ClassConfiguration, Reason: "org_id_whitespace",
			Message: fmt.Sprintf("ORG_ID %q has leading or trailing whitespace; the organization id is matched exactly", raw)}
	case raw == DevOrgSentinel:
		return "", &Error{Class: ClassConfiguration, Reason: "org_id_dev_sentinel",
			Message: "ORG_ID is the development sentinel local-dev-org; an AWS Marketplace deployment must run under its own organization id"}
	}
	return raw, nil
}
