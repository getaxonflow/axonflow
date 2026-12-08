// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

// Package deploymode holds the ONE definition of what each DEPLOYMENT_MODE
// means: which migration categories it applies, and therefore which tables a
// deployment running under it actually has.
//
// # WHY THIS IS A SHARED PACKAGE AND NOT A COPY
//
// The map below used to live in platform/agent/migration_helpers.go, where it
// is the input to getMigrationPaths - the function that decides which
// migrations/<category>/ directories are applied, and hence which tables
// exist. Nothing outside package agent could ask it a question, so a second
// process that needed to know "does this deployment have the enterprise
// schema" had two options: import package agent (which the orchestrator
// cannot), or restate the answer.
//
// Restating it is the defect this package exists to prevent. A predicate
// derived from a SECOND list of modes disagrees with the migration selector
// on exactly the day someone adds a mode to one and not the other, and the
// symptom is a process querying a table its own deployment never created.
// platform/agent/migration_helpers.go now aliases these values rather than
// declaring its own, so there is one list and one meaning.
//
// # THE TWO AXES, AND WHY BOTH LIVE HERE (#3713)
//
// DEPLOYMENT_MODE decides two different things, and they answer differently:
//
//   - SCHEMA - which migration categories a deployment applies, and therefore
//     which tables it has. AppliesCategory, AppliesEnterpriseSchema.
//
//   - RUNTIME POSTURE - whether the process runs the Community posture, in
//     which authentication and licence validation are bypassed; and whether it
//     runs the community-SaaS posture, which is its own thing again.
//     IsCommunityPosture, IsCommunitySaasPosture and their Current* forms.
//
// The two columns:
//
//	| DEPLOYMENT_MODE      | enterprise schema | Community posture |
//	|----------------------|-------------------|-------------------|
//	| "" (unset)           | no  (see Unset)   | no  (fails closed)|
//	| "community"          | no                | YES               |
//	| "evaluation"         | no                | no                |
//	| "community-saas"     | no                | no                |
//	| "saas", in-vpc-*     | yes               | no                |
//
// THE ROW THAT MATTERS IS THE FIRST, and it is the open, measured issue #3128:
// unset selects the `community` SCHEMA while getting the enterprise runtime
// posture. Three inputs have the community schema without the Community
// posture - unset, `evaluation` and `community-saas` - and only two of those
// are among the ten RECOGNISED spellings, because unset is resolved by Resolve
// rather than declared as a mode. (Counting the columns as merely unequal gives
// eight of ten, which is a true number that measures nothing interesting: it
// counts `saas` too, where "enterprise schema, enterprise posture" is exactly
// what anyone would expect.)
//
// The table is not prose - deploymode_test.go computes both columns for every
// recognised spelling and requires this partition, and
// TestUnsetDisagreesAcrossTheTwoAxes covers the unset row the table cannot.
//
// # BACKEND PROFILES ARE A NARROW SCHEMA EXTENSION, NOT A FOURTH MODE
//
// An AxonFlow-operated fleet name is not an edition. AXONFLOW_BACKEND_PROFILE
// can add one or more reviewed, exact migrations to one compatible mode
// without changing that mode's posture, importing a whole unrelated category
// or granting an Enterprise limit. BackendProfileMigrationLocations is the
// selector seam; the Has*BackendSchema predicates are the corresponding
// schema-availability questions.
// Tenant entitlement still comes from authenticated server-side authority and
// durable quota, never from either environment variable.
//
// Until #3713 the posture half had no home. It was written out at each site
// that needed it: TWICE byte-identically, as
// `os.Getenv("DEPLOYMENT_MODE") == "community"` in platform/agent/run.go and
// platform/orchestrator/run.go; a THIRD time in platform/shared/corspolicy
// spelled through local constants (`os.Getenv(deploymentModeEnv) ==
// communityMode`), which is why scripts/lint-deployment-mode.sh - which greps
// for the literal - never saw it and never allow-listed it; and a FOURTH time
// in platform/agent/dev_token_handler.go with deliberately different semantics.
// So the disagreement above was invisible: no file held both answers, and the
// only way to notice that unset means opposite things was to have read both
// halves of the tree. Putting the two axes in one package is the fix - not
// because they agree, but because they do not.
//
// # WHAT IT STILL DOES NOT DECIDE
//
//   - Which BUILD is running - platform/shared/edition. The community-SaaS
//     fleet runs the enterprise-tagged binary, so no value here answers it.
//   - What a customer is ENTITLED to - the licence, never this variable.
package deploymode

import (
	"os"
	"sort"

	"axonflow/platform/decision/registry"
)

// EnvDeploymentMode is the variable every deployment surface sets.
const EnvDeploymentMode = "DEPLOYMENT_MODE"

// EnvBackendProfile selects an explicitly reviewed backend capability profile
// within a deployment fleet. It is a separate axis from DEPLOYMENT_MODE: a
// fleet name is not an edition, and adding a narrowly scoped schema capability
// must not silently grant the fleet every Enterprise table or limit.
const EnvBackendProfile = "AXONFLOW_BACKEND_PROFILE"

// BackendProfileHostedFinCrime is the Enterprise-backed FinCrime profile for
// the AxonFlow-operated community-saas fleet. The profile adds only the
// reviewed FinCrime admission schema. It does not grant any tenant the
// capability; subscription, owner approval and durable quota remain separate
// server-side admission legs.
const BackendProfileHostedFinCrime = "hosted-fincrime"

// BackendProfileHostedCommercial is the paid shared-Hosted profile. Shared
// multi-tenant Hosted may install the FinCrime admission schema, but it must
// never acquire the dedicated Square action gateway's broker, grant roles,
// secret registry, or durable send authority. The latter remains exclusive to
// a dedicated Enterprise deployment and is hard-disabled in shared Hosted.
const BackendProfileHostedCommercial = "hosted-commercial"

// BackendProfileSelfHostedOutcomes installs the durable schema used by the
// independently entitled payment_exception and support_refund modules on an
// Enterprise self-hosted deployment.  It selects only the reviewed
// outcome migrations that make up the current schema and its tenant-isolation
// boundary; it does not import the
// rest of the AxonFlow-operated community-SaaS category and it grants no
// module to any tenant.  A seller-issued deployment licence, a separately
// authenticated tenant grant and self-hosted eligibility proof remain the
// runtime authority (ADR-070 / #4486).
const BackendProfileSelfHostedOutcomes = "self-hosted-outcomes"

const hostedFinCrimeMigration = "enterprise/166_fincrime_score_admission.sql"

var hostedCommercialMigrations = []string{
	hostedFinCrimeMigration,
}

var selfHostedOutcomeMigrations = []string{
	"community-saas/189_hosted_subscriptions.sql",
	"community-saas/191_hosted_billing_rls.sql",
	"community-saas/195_hosted_outcome_case_store.sql",
	"community-saas/205_hosted_outcome_module_quota.sql",
	"community-saas/206_hosted_billing_app_role_boundary.sql",
	"community-saas/207_self_hosted_outcome_authority_references.sql",
	"community-saas/208_hosted_outcome_investigation_receipts.sql",
	"community-saas/215_self_hosted_outcome_marketplace_eligibility.sql",
	"community-saas/218_hosted_outcome_admit_burst_200.sql",
}

type backendProfile struct {
	requiredMode       string
	migrationLocations []string
}

var backendProfiles = map[string]backendProfile{
	BackendProfileHostedFinCrime: {
		requiredMode:       ModeCommunitySaas,
		migrationLocations: []string{hostedFinCrimeMigration},
	},
	BackendProfileHostedCommercial: {
		requiredMode:       ModeCommunitySaas,
		migrationLocations: hostedCommercialMigrations,
	},
	BackendProfileSelfHostedOutcomes: {
		requiredMode:       "in-vpc-enterprise",
		migrationLocations: selfHostedOutcomeMigrations,
	},
}

// EnvLicenceTransition is how an operator whose Enterprise licence has ENDED
// tells this process WHY it is in the community posture.
//
// # WHY A SECOND VARIABLE, AND NOT AN INFERENCE FROM THE FIRST
//
// The marketplace template already has the operator control: its
// LicenceTransitionMode parameter overrides DEPLOYMENT_MODE to `community` on
// the agent and the orchestrator only, so an expired key cannot crash-loop the
// enforcement plane (ee/platform/aws-marketplace/cloudformation-ecs-fargate.yaml,
// parameter at :468, condition IsLicenceTransition at :1683, applied at
// AgentTaskDefinition and OrchestratorTaskDefinition, never the portal).
//
// What reaches the container is the OVERRIDDEN value and nothing else. From
// inside the process, "this deployment has always been Community" and "this
// deployment's Enterprise licence ended last week and it is being wound down"
// are the same nine bytes. Every control that must fire for the first and must
// NOT fire for the second therefore has nothing to read: the difference is not
// in DEPLOYMENT_MODE, and it never was (#4094).
//
// So the transition is DECLARED rather than inferred. The declaration is set by
// the same CloudFormation condition, on the same two task definitions, as the
// override itself - one place to configure, so the two cannot come to disagree
// about whether a deployment is in transition.
//
// It grants nothing. It is configuration and it is not signed, so it can only
// ever make a boundary SOFTER for a deployment that has stopped paying, which
// is the direction an operator can already take by not renewing. The standing
// rule that a mode "may narrow what a build registers, it never grants a limit"
// is unaffected: no limit, capability or construct is unlocked by this value.
const EnvLicenceTransition = "AXONFLOW_LICENCE_TRANSITION"

// CategoryEnterprise is the migrations/enterprise/ directory: the tables that
// exist only on a deployment that applies the Enterprise schema.
const CategoryEnterprise = "enterprise"

// ModeCommunity and ModeCommunitySaas are the two canonical modes that select a
// RUNTIME POSTURE of their own. They are spelled here once and used both as
// keys of canonicalModes below and by the posture predicates, so the schema
// half and the posture half cannot come to disagree about how the mode is
// spelled - which is the narrowest version of the defect #3713 fixed.
const (
	ModeCommunity     = "community"
	ModeCommunitySaas = "community-saas"
)

// canonicalModes maps every RECOGNISED DEPLOYMENT_MODE to the migration
// categories it loads, in apply order, as slash-separated paths relative to
// the migrations/ root.
//
// This map is the ONLY definition of "recognised". A value that is neither a
// key here nor a key of Aliases is REFUSED - getMigrationPaths returns an
// error and the agent refuses to boot. It does not fall through to the widest
// set, which is what shipped before #3167: `enterprise` - the value our own
// docker-compose.enterprise.yml has always defaulted to - was not a case, so
// every self-hosted enterprise stack silently applied the SaaS set, including
// all three industry verticals it never asked for.
var canonicalModes = map[string][]string{
	ModeCommunity:       {"core"},
	"evaluation":        {"core"},
	ModeCommunitySaas:   {"core", "community-saas"},
	"in-vpc-enterprise": {"core", "enterprise"},
	"in-vpc-healthcare": {"core", "enterprise", "industry/healthcare"},
	"in-vpc-banking":    {"core", "enterprise", "industry/banking"},
	"in-vpc-travel":     {"core", "enterprise", "industry/travel"},
	"saas":              {"core", "enterprise", "industry/healthcare", "industry/banking", "industry/travel"},
}

// aliases maps accepted non-canonical spellings onto a canonical mode. An
// alias is recognised; anything outside these two maps is not.
//
//   - "invpc"      predates the in-vpc-<vertical> split and is still accepted
//     by the marketplace CloudFormation template's AllowedValues.
//   - "enterprise" is what docker-compose.enterprise.yml, docker-compose.test.yml
//     and docker/docker-compose.base.yaml default to, and what
//     scripts/setup-e2e-testing.sh writes into .env. It denotes a single-tenant
//     self-hosted enterprise deployment, which is in-vpc-enterprise. (#3167)
var aliases = map[string]string{
	"invpc":      "in-vpc-enterprise",
	"enterprise": "in-vpc-enterprise",
}

// Unset is what an EMPTY DEPLOYMENT_MODE resolves to for SCHEMA selection.
//
// It is `community`, unchanged since before #3167. See
// platform/agent/migration_helpers.go's unsetDeploymentMode, which aliases
// this, for the full argument and for why the divergence from
// isCommunityMode() is issue #3128 rather than a bug fixed here.
const Unset = "community"

// # THE THREE NORMALISATION RULES FOR DEPLOYMENT_MODE, IN ONE PLACE (#3637 item 7)
//
// Every site that reads the variable applies one of three rules, and each rule
// is deliberate. They are listed here so the next author picks one ON PURPOSE
// rather than inheriting whichever file they happen to be editing. None of the
// three is a security defect: the fail-closed sites (admin auth, the dev-token
// gate) refuse an unknown value regardless of how they spell the known ones.
//
//   - EXACT (no trim, no case-fold): this package's Resolve and the schema
//     predicates; platform/agent/run.go; platform/orchestrator/run.go and its
//     llm/bootstrap.go; platform/shared/policy/dynamic_evaluator.go;
//     ee/platform/customer-portal/config/deployment.go and
//     api/provision_admin_password.go. Reason: the string selects the database
//     SCHEMA, and normalising it would silently accept a value the operator
//     did not write (see Resolve below).
//   - TRIM ONLY: ee/platform/customer-portal/middleware/admin_auth.go. Reason:
//     the ENVIRONMENT=" production" incident - a leading space in a task
//     definition turned a production check into a non-production one. The mode
//     is trimmed and then matched exactly; the fail-closed default stands.
//   - TRIM + LOWER-CASE: platform/agent/dev_token_handler.go. Reason: a
//     fail-closed gate that must NOT inherit its accepting set from the helper
//     that disables auth (#2541), allow-listed in scripts/lint-deployment-mode.sh
//     with that justification. It widens what it ACCEPTS as a known mode; it
//     never widens what it permits.
//
// Adding a fourth rule is a decision to record here first.
//
// Resolve maps a raw DEPLOYMENT_MODE value onto a canonical mode, and reports
// whether the value was recognised at all.
//
// The value is matched EXACTLY - not trimmed, not case-folded - because this
// string selects the database schema, and normalising it would silently accept
// a value the operator did not write.
func Resolve(raw string) (mode string, recognised bool) {
	if raw == "" {
		return Unset, true
	}
	if canonical, ok := aliases[raw]; ok {
		return canonical, true
	}
	if _, ok := canonicalModes[raw]; ok {
		return raw, true
	}
	return "", false
}

// RecognisedModes returns every accepted DEPLOYMENT_MODE spelling - canonical
// names and aliases - sorted.
func RecognisedModes() []string {
	out := make([]string, 0, len(canonicalModes)+len(aliases))
	for m := range canonicalModes {
		out = append(out, m)
	}
	for m := range aliases {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

// RecognisedBackendProfiles returns every accepted non-empty backend profile,
// sorted. An empty profile is the safe default and adds no schema.
func RecognisedBackendProfiles() []string {
	out := make([]string, 0, len(backendProfiles))
	for profile := range backendProfiles {
		out = append(out, profile)
	}
	sort.Strings(out)
	return out
}

// BackendProfileMigrationLocations resolves a backend profile for a deployment
// mode and returns its exact migration locations relative to migrations/.
//
// Empty is accepted and adds nothing. Unknown profiles and profiles paired
// with the wrong mode are refused: widening a schema on configuration error is
// not recoverable. Returned slices are copies so callers cannot mutate this
// package's migration selector input.
func BackendProfileMigrationLocations(rawProfile, rawMode string) ([]string, bool) {
	mode, recognised := Resolve(rawMode)
	if !recognised {
		return nil, false
	}
	if rawProfile == "" {
		return nil, true
	}
	profile, ok := backendProfiles[rawProfile]
	if !ok {
		return nil, false
	}
	if mode != profile.requiredMode {
		return nil, false
	}
	return append([]string(nil), profile.migrationLocations...), true
}

// HasFinCrimeBackendSchema reports whether a mode/profile pair installs the
// FinCrime admission schema. This is a schema-availability predicate, not a
// tenant entitlement predicate. Full Enterprise-schema modes already include
// migration 166; community-saas includes it only through the explicit Hosted
// FinCrime profile.
func HasFinCrimeBackendSchema(rawMode, rawProfile string) bool {
	mode, recognised := Resolve(rawMode)
	if !recognised {
		return false
	}
	if AppliesCategory(mode, CategoryEnterprise) {
		return rawProfile == ""
	}
	locations, ok := BackendProfileMigrationLocations(rawProfile, rawMode)
	if !ok {
		return false
	}
	for _, location := range locations {
		if location == hostedFinCrimeMigration {
			return true
		}
	}
	return false
}

// CurrentHasFinCrimeBackendSchema applies HasFinCrimeBackendSchema to this
// process's deployment mode and backend profile.
func CurrentHasFinCrimeBackendSchema() bool {
	return HasFinCrimeBackendSchema(Current(), os.Getenv(EnvBackendProfile))
}

// HasHostedSquareSandboxBackendSchema reports whether a dedicated Enterprise
// deployment carries the action-gateway migration chain. Shared Hosted never
// does, including with the hosted-commercial profile.
func HasHostedSquareSandboxBackendSchema(rawMode, rawProfile string) bool {
	mode, recognised := Resolve(rawMode)
	if !recognised {
		return false
	}
	if AppliesCategory(mode, CategoryEnterprise) {
		return rawProfile == ""
	}
	return false
}

// HasSelfHostedOutcomeBackendSchema reports whether a mode/profile pair
// installs the durable payment/refund module schema.  This is schema
// availability only: it never implies that either module is licensed,
// granted, within quota or operationally ready.
func HasSelfHostedOutcomeBackendSchema(rawMode, rawProfile string) bool {
	mode, recognised := Resolve(rawMode)
	if !recognised || mode != "in-vpc-enterprise" {
		return false
	}
	locations, ok := BackendProfileMigrationLocations(rawProfile, rawMode)
	if !ok || len(locations) != len(selfHostedOutcomeMigrations) {
		return false
	}
	for i, location := range selfHostedOutcomeMigrations {
		if locations[i] != location {
			return false
		}
	}
	return true
}

// CurrentHasSelfHostedOutcomeBackendSchema applies
// HasSelfHostedOutcomeBackendSchema to this process's deployment mode and
// backend profile.
func CurrentHasSelfHostedOutcomeBackendSchema() bool {
	return HasSelfHostedOutcomeBackendSchema(Current(), os.Getenv(EnvBackendProfile))
}

// AppliesCategory reports whether a deployment running under the raw
// DEPLOYMENT_MODE value applies the named migration category, and therefore
// whether the tables that category creates can exist there.
//
// # THE UNRECOGNISED CASE ANSWERS YES, DELIBERATELY
//
// An unrecognised value makes the agent refuse to boot (getMigrationPaths
// returns an error), so no deployment reaches steady state with one. A caller
// that does not validate the value faces two wrongs: answering NO would stop
// it consulting a table that may well exist, silently ignoring every record in
// it. Answering YES restores exactly the behaviour that shipped before this
// predicate existed - a read that fails, is counted and is logged once per TTL
// window. The second is recoverable and the first is silent, so this answers
// YES.
func AppliesCategory(raw, category string) bool {
	mode, recognised := Resolve(raw)
	if !recognised {
		return true
	}
	for _, c := range canonicalModes[mode] {
		if c == category {
			return true
		}
	}
	return false
}

// Current returns this process's raw DEPLOYMENT_MODE value.
//
// It is the ONE env read of the variable in this package, and this file is on
// scripts/lint-deployment-mode.sh's allow-list because of it. Every other
// package asks its question through Current or through a predicate below,
// rather than reading the variable itself - which is what the lint exists to
// enforce, and why the read is spelled with the literal the lint greps for
// rather than with EnvDeploymentMode.
func Current() string {
	return os.Getenv("DEPLOYMENT_MODE")
}

// CanonicalModes returns a COPY of the mode-to-categories map.
//
// A copy, not the map itself. These were package-private to platform/agent
// before #3602 moved them here; exporting the map object would let any package
// in the tree mutate the migration selector's own input at runtime, and the
// selector decides which database schema a deployment applies. The cost is one
// allocation at the two init-time call sites that take it.
func CanonicalModes() map[string][]string {
	out := make(map[string][]string, len(canonicalModes))
	for mode, cats := range canonicalModes {
		out[mode] = append([]string(nil), cats...)
	}
	return out
}

// Aliases returns a COPY of the alias map, for the reason CanonicalModes gives.
func Aliases() map[string]string {
	out := make(map[string]string, len(aliases))
	for k, v := range aliases {
		out[k] = v
	}
	return out
}

// AppliesEnterpriseSchema reports whether THIS process's deployment applies
// migrations/enterprise/, read from the environment.
//
// It is the question a caller asks before wiring a store over an
// Enterprise-only table. It is deliberately NOT "is this an enterprise
// BUILD": the build tag decides which code compiles, and DEPLOYMENT_MODE
// decides which schema was applied. The community-saas fleet runs the
// enterprise-tagged binary against the `community-saas` schema, so the two
// answers differ there - which is the whole reason this function exists.
func AppliesEnterpriseSchema() bool {
	return AppliesCategory(Current(), CategoryEnterprise)
}

// IsCommunityPosture reports whether raw selects the Community RUNTIME posture.
//
// Community posture bypasses licence validation AND authentication
// (platform/agent/authenticator.go returns a synthetic identity with no
// credential), skips the MCP connector permission check, auto-approves
// require_approval policies and lets a request body assert its own tenant. It
// is the single most permissive posture the platform has.
//
// # THE ACCEPTING SET IS EXACTLY ONE TOKEN, AND THAT IS THE WHOLE CONTRACT
//
//	| DEPLOYMENT_MODE        | Community posture? |
//	|------------------------|--------------------|
//	| "community"            | YES                |
//	| "" (unset)             | no                 |
//	| any other known mode   | no                 |
//	| " community"           | no                 |
//	| "Community"            | no                 |
//	| anything unrecognised  | no                 |
//
// #3096: `raw == ""` used to be in the true set, so a deployment that simply
// never set DEPLOYMENT_MODE - a bare `docker run` of the published image
// (neither Dockerfile sets a default), `go run ./platform/agent` - silently ran
// with authentication disabled. The burden of proof is now inverted: the
// permissive posture must be ASKED for by name, and everything else, including
// the empty string, gets the enterprise posture. That is the same fail-open-on-
// unset shape #2287/#3068 fixed in the portal's isAdminAuthRequired.
//
// # WHY THIS DOES NOT GO THROUGH Resolve
//
// Resolve accepts aliases and would accept any future alias of `community`.
// Here every widening of the accepting set DISABLES authentication and there is
// no dominating rule, so the set is the canonical token and nothing else - not
// trimmed, not case-folded, not aliased. " community" therefore fails closed,
// and fails LOUDLY, because the agent then demands a licence it was not given.
// TestNoAliasSelectsAPosture holds the alias half of that: if an alias onto
// `community` is ever declared, the schema half would accept it here and the
// posture half would not, and that test fails until the decision is made.
func IsCommunityPosture(raw string) bool {
	return raw == ModeCommunity
}

// IsLicenceTransition reports whether raw DECLARES that this deployment's
// Enterprise licence has ended and the deployment is being kept serving.
//
// The accepting set is exactly the community posture's token, for
// IsCommunityPosture's reason: the template writes ONE value onto both the
// override and this declaration, so a second spelling here would let a stack be
// half-transitioned - the enforcement plane in the community posture while
// nothing knows why - which is worse than either end state. It is not trimmed,
// not case-folded and not aliased, so " community" declares nothing and the
// controls that read this keep behaving as they do for a deployment that never
// held a licence.
//
// Reading it is the only thing this value is for. It selects no schema, no
// posture and no capability; see EnvLicenceTransition for why it exists at all.
func IsLicenceTransition(raw string) bool {
	return raw == ModeCommunity
}

// CurrentIsLicenceTransition reports IsLicenceTransition for THIS process.
//
// The raw form above exists so the contract can be tested without an
// environment, which is the pairing every predicate in this file uses.
func CurrentIsLicenceTransition() bool {
	return IsLicenceTransition(os.Getenv(EnvLicenceTransition))
}

// IsCommunitySaasPosture reports whether raw selects the community-SaaS
// posture: the shared, AxonFlow-operated multi-tenant server
// (try.getaxonflow.com). No Ed25519 licence, but registration credentials ARE
// required; rate limits are enforced; Ollama is the only permitted LLM.
//
// It is deliberately NOT a member of IsCommunityPosture's true set. A csaas
// deployment is its own mode, and treating the two as one gate would re-enable
// the feature surfaces csaas explicitly disables - and would disable
// authentication on a server that is on the public internet.
//
// The accepting set is exactly one token, for IsCommunityPosture's reason.
func IsCommunitySaasPosture(raw string) bool {
	return raw == ModeCommunitySaas
}

// CurrentIsCommunityPosture reports IsCommunityPosture for THIS process.
//
// This is the function every caller wants; the raw form exists so the contract
// can be tested without an environment. Before #3713 there was no such
// function, and the four call sites that needed the answer each wrote the
// comparison out - two byte-identically, a third through local constants that
// hid it from the lint, and a fourth with deliberately different semantics.
func CurrentIsCommunityPosture() bool {
	return IsCommunityPosture(Current())
}

// CurrentIsCommunitySaasPosture reports IsCommunitySaasPosture for THIS
// process. Three sites wrote this comparison out before #3713.
func CurrentIsCommunitySaasPosture() bool {
	return IsCommunitySaasPosture(Current())
}

// =============================================================================
// The ENTITLEMENT axis (#3713)
// =============================================================================

// enterpriseEntitledModes names, for every CANONICAL mode, whether a deployment
// running under it is entitled to Enterprise resource limits by the shape of
// the deployment itself rather than by an AXONFLOW_LICENSE_KEY.
//
// # THIS IS A THIRD AXIS, AND IT IS NOT THE SCHEMA ONE
//
// DEPLOYMENT_MODE already answers two different questions in this package: which
// migration categories apply (AppliesCategory - "can this table exist"), and
// which runtime posture is in force. This map answers a third: "what has been
// paid for". The three coincide on most inputs and are not the same question,
// which is exactly the trap #3713 was:
// platform/shared/policy.resolveConnectorLimitTier asked "is the mode string
// literally community or empty" and treated every other answer as Enterprise,
// so `community-saas` and `evaluation` - neither of which is an Enterprise
// deployment under any axis - received unlimited custom-policy connectors, and
// so did a typo.
//
// # WHY IT IS A DECLARED TABLE AND NOT DERIVED FROM canonicalModes
//
// The derivation is available and tempting: every mode entitled here is also a
// mode whose categories include CategoryEnterprise, so
// `AppliesCategory(mode, CategoryEnterprise)` returns this map today, for free,
// and stays total by construction. It is deliberately NOT used.
//
// AppliesEnterpriseSchema's own doc comment is the argument. It exists because
// the schema answer and the edition answer already disagree - the community-saas
// fleet runs the Enterprise-tagged binary against the community-saas schema - so
// borrowing one axis to answer another is a known defect shape here, not a
// hypothetical. Deriving entitlement from the migration categories would mean
// that the day a mode gains one Enterprise-only TABLE it silently gains
// unlimited Enterprise LIMITS, decided by whoever edited the migration
// selector. The cost of declaring it is this map and the totality test that
// keeps it complete; the benefit is that moving a mode across the entitlement
// line has to be typed on purpose.
//
// TestTheEntitlementAndSchemaAxesAgreeToday pins the coincidence, so the two
// tables cannot drift apart unnoticed either: they agree on every recognised
// mode today, and the day they must not, that test is where it gets said.
//
// # THE UNRECOGNISED CASE ANSWERS NO, AND THAT IS THE OPPOSITE OF AppliesCategory
//
// AppliesCategory answers YES for an unrecognised value, deliberately, and its
// comment gives the reason: for a schema READ the recoverable wrong is to try
// the table and fail. Entitlement has no such symmetry. The permissive answer
// grants a paid limit to a value nobody validated - before #3713 a misspelled
// DEPLOYMENT_MODE was indistinguishable from a purchased Enterprise licence -
// so this axis fails CLOSED and an unrecognised mode gets nothing here. It can
// still be entitled by a licence key - which is a NARROWER grant than a mode
// string but, on the connector-limit path at least, not a verified one: see the
// "WHAT THE LICENCE KEY IS AND IS NOT" note on
// platform/shared/policy.resolveConnectorLimitTier before repeating the claim
// that a licence key is the checked surface.
//
// Every canonical mode must appear. A mode present in canonicalModes and absent
// here resolves to false, which is the safe direction, and
// TestEveryCanonicalModeHasAnEntitlement fails until it is classified.
var enterpriseEntitledModes = map[string]bool{
	// Not entitled by deployment shape. Each of these is entitled, if at all,
	// by an AXONFLOW_LICENSE_KEY - which is how the free Evaluation tier is
	// granted ("get a free Evaluation license for 5 connectors"), and the
	// reason `evaluation` does not entitle itself by name.
	"community":      false,
	"evaluation":     false,
	"community-saas": false,
	// Entitled by the deployment contract. These are single-tenant or
	// first-party Enterprise deployments; there is no free spelling of them.
	"in-vpc-enterprise": true,
	"in-vpc-healthcare": true,
	"in-vpc-banking":    true,
	"in-vpc-travel":     true,
	"saas":              true,
}

// IsEnterpriseEntitled reports whether a deployment running under the raw
// DEPLOYMENT_MODE value is entitled to Enterprise resource limits by virtue of
// the deployment mode alone.
//
// It is NOT the whole entitlement answer: a caller that returns early on true
// must still consult AXONFLOW_LICENSE_KEY on false, because that is where the
// Community and Evaluation tiers are distinguished. It answers only the half
// that DEPLOYMENT_MODE can answer.
//
// Aliases resolve first, so `enterprise` and `invpc` answer for
// in-vpc-enterprise. An unrecognised value answers false; see the map's
// comment for why this axis inverts AppliesCategory's choice.
func IsEnterpriseEntitled(raw string) bool {
	mode, recognised := Resolve(raw)
	if !recognised {
		return false
	}
	return enterpriseEntitledModes[mode]
}

// CurrentIsEnterpriseEntitled applies IsEnterpriseEntitled to THIS process's
// DEPLOYMENT_MODE.
func CurrentIsEnterpriseEntitled() bool {
	return IsEnterpriseEntitled(Current())
}

// PlaneEdition is the edition of the IN-PROCESS ENFORCEMENT PLANES this build
// carries (#3895).
//
// It answers "what can this binary's planes discharge", which is a property of
// the build and its deployment mode and NOT of a customer's licence: a
// community binary genuinely has no approval tables, so a plane in it cannot be
// handed an approval_challenge whatever a licence says. The other edition
// question - what may this customer WRITE - is the licensed construct set and
// is platform/shared/authoringedition's, read per publication from a verified
// licence. Answering the first from a licence would let an expired key silently
// narrow what a plane advertises to the decision point, turning a billing event
// into a decision change.
//
// IT LIVES HERE BECAUSE IT IS A DEPLOYMENT-MODE QUESTION. It was briefly in
// authoringedition, which made every importer of it look like a process that
// resolves an authoring edition - platform/agent among them - and the #3956
// deployment guard then demanded a licence key in the agent's compose services
// for a read that never touches a licence.
//
// An UNRECOGNISED mode is refused rather than folded onto Community.
// AppliesCategory answers "yes" for one, which is correct for schema selection
// (a read that fails is recoverable, a schema that is missing is not) and is
// the wrong direction here: it would register the Enterprise plane set on a
// deployment nobody could classify.
func PlaneEdition() (registry.Edition, bool) {
	mode, recognised := Resolve(Current())
	if !recognised {
		return registry.EditionUnspecified, false
	}
	if AppliesCategory(mode, CategoryEnterprise) {
		return registry.EditionEnterprise, true
	}
	return registry.EditionCommunity, true
}
