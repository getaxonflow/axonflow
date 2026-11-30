// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package authoring

import (
	"fmt"
	"sort"
	"strings"

	"axonflow/platform/decision/pdp"
)

// Severity separates a refusal from a warning.
//
// The distinction is carried in data rather than in the caller's head because
// the source specification's save-time table has both, and collapsing them in
// either direction is a real product defect. Promoting every warning to a
// refusal makes a legitimate document unsavable: a group-scoped policy written
// before the directory connector is wired up is an ordinary intermediate state.
// Demoting every refusal to a warning is worse, and is the state the legacy
// policy tables are in.
type Severity string

const (
	// SeverityReject blocks the save. The document cannot be stored, compiled,
	// signed or published while a rejection stands.
	SeverityReject Severity = "reject"
	// SeverityWarn is surfaced and recorded and does not block. A warning
	// describes a policy that is well formed and will not do what it appears
	// to: one that can never match, or (#4371) an approval requirement that
	// binds where it cannot hold and is refused there rather than held. Either
	// is the author's choice to make knowingly.
	SeverityWarn Severity = "warn"
)

// Reason codes owned by this package. The relayed pdp rule names are NOT
// duplicated here; they are referenced through pdp's own constants in the
// declaration table below, so renaming one there fails this compilation rather
// than silently orphaning a code a portal is rendering.
const (
	// CodeActionNotRegistered rejects a selector naming an action the registry
	// does not contain. The legacy evaluators matched on terminal names and
	// string heuristics, so a typo produced a policy that quietly governed
	// nothing.
	CodeActionNotRegistered = "ACTION_NOT_REGISTERED"
	// CodeSelectorMatchesNoRegisteredAction rejects a selector whose required
	// tags no registered action carries. It is the catalog-aware half of
	// pdp.RuleEmptySelector: pdp can see that a selector names nothing, and
	// only the registry can see that a selector names something that does not
	// exist.
	CodeSelectorMatchesNoRegisteredAction = "SELECTOR_MATCHES_NO_REGISTERED_ACTION"
	// CodeArgumentNotInActionSchema rejects a condition reading a caller
	// argument that is not in the declared argument schema of every action the
	// selector reaches. This is the source specification's FIELD_NOT_IN_SCHEMA
	// as written ("absent from the schema of any tool the selector matches");
	// pdp checks the condition against the document's attribute list, which is
	// the other half of the same rule and cannot see the registry.
	CodeArgumentNotInActionSchema = "ARGUMENT_NOT_IN_ACTION_SCHEMA"
	// CodeLevelNotDeclared rejects a read of resource.<level>.* where the
	// level is not an ancestor of every resource type the selector reaches. An
	// undeclared level resolves to nothing, and a constraint scoped by nothing
	// is a constraint that silently does not apply.
	CodeLevelNotDeclared = "LEVEL_NOT_DECLARED"
	// CodeScopeRequiresRecursion rejects a containment scope over a resource
	// type whose hierarchy is not recursive. The closure would always be
	// empty, so the scope never matches and the policy reads as active.
	CodeScopeRequiresRecursion = "SCOPE_REQUIRES_RECURSION"
	// CodeRealmNotDeclared rejects a scope naming a realm the registry does
	// not declare. A validly formed identifier from an undeclared realm is not
	// a trusted identifier, and admitting one lets a policy be scoped to a
	// population nothing vouches for.
	CodeRealmNotDeclared = "REALM_NOT_DECLARED"
	// CodeGroupScopeWithoutGraph warns that a policy is scoped to a group in a
	// realm with no group graph. The closure is authoritatively empty there, so
	// the policy can never match and the author probably meant to scope to the
	// principal.
	CodeGroupScopeWithoutGraph = "GROUP_SCOPE_WITHOUT_GRAPH"
	// CodeObligationConflict rejects obligations that will certainly co-apply
	// and that the family algebra refuses to compose. Detecting it at save time
	// matters because the runtime behaviour is a denial: the composition step
	// denies rather than silently picking one, so an undetected conflict is an
	// action that is authorized by policy and refused in production.
	CodeObligationConflict = "OBLIGATION_CONFLICT"
	// CodeDisclosureTargetNotALeaf rejects a disclosure transform whose target
	// covers no declared payload leaf of any action the selector reaches. A
	// redaction that lands on nothing is indistinguishable at runtime from a
	// redaction that was applied.
	CodeDisclosureTargetNotALeaf = "DISCLOSURE_TARGET_NOT_A_LEAF"
	// CodeConstraintNeverBinds rejects a constraint that is structurally
	// incapable of binding: its exception is unconditional, or its condition is
	// the negation of the unconditional truth. It is this model's form of the
	// source specification's CEILING_CAPS_PERMIT, which is inexpressible here
	// because an ADR-065 constraint has no verdict field to set to permit.
	CodeConstraintNeverBinds = "CONSTRAINT_NEVER_BINDS"
	// CodeDeadPermission warns that a permission is wholly suppressed by an
	// unconditional non-pierceable constraint of at least its scope and action
	// reach. The permission is well formed and can never produce a permit.
	CodeDeadPermission = "DEAD_PERMISSION"
	// CodeCatalogDisagreement rejects a document whose derived registry copy
	// disagrees with the catalog it is being validated against. The copy exists
	// because the compiled bundle has to be self contained; this rule is what
	// stops the copy becoming a second, editable source of truth.
	CodeCatalogDisagreement = "CATALOG_DISAGREEMENT"
	// CodeEnvelopeInvalid rejects a malformed authoring envelope: an
	// unrecognised api_version, a missing document identifier, a
	// non-positive version, or a version that does not advance the version it
	// supersedes.
	CodeEnvelopeInvalid = "DOCUMENT_ENVELOPE_INVALID"
	// CodeApproverIsAuthor rejects a publication whose approver set does not
	// contain an approver distinct from the author. ADR-065 requires the
	// configured separation of author and approver duties at activation, and
	// self-approval is the way that requirement is usually lost.
	CodeApproverIsAuthor = "APPROVER_IS_AUTHOR"
	// CodeSelfApprovalReasonRequired rejects a SELF-APPROVED publication that
	// states no reason where separation of duties applies and the deployment
	// granted self-approval. PRD v11 §1.12: every self-approved publish records
	// the reason and the fact on the audit row, and a self-approval with no
	// reason is the unexplained exception that row exists to prevent.
	CodeSelfApprovalReasonRequired = "SELF_APPROVAL_REASON_REQUIRED"
	// CodeSelfApprovalReasonWithoutSelfApproval rejects a self-approval reason
	// on a publication that names an approver other than the author. The reason
	// is signed into provenance and written on the audit row as the explanation
	// of a self-approval; on a two-person publication it would record one that
	// did not happen.
	CodeSelfApprovalReasonWithoutSelfApproval = "SELF_APPROVAL_REASON_WITHOUT_SELF_APPROVAL"
	// CodeGroupScopeNotInEdition rejects a group-scoped policy on an edition
	// that does not carry the nested group graph the scope resolves through.
	// Distinct from CodeGroupScopeWithoutGraph, which warns that a REALM has no
	// group concept: that is a fact about the directory and the remedy is to
	// scope to the principal, while this is a fact about the licence and the
	// remedy is an upgrade. One code for both would put the wrong sentence in
	// front of half the authors who hit it.
	CodeGroupScopeNotInEdition = "GROUP_SCOPE_NOT_IN_EDITION"
	// CodeObligationFamilyNotInEdition rejects an obligation whose family the
	// edition does not carry. The FAMILY is named rather than the type because
	// the family is what the edition ladder rules and what the composition
	// algebra is written over; naming the type alone would invite an author to
	// try the next type in the same family.
	CodeObligationFamilyNotInEdition = "OBLIGATION_FAMILY_NOT_IN_EDITION"
	// CodeAttributeNamespaceNotInEdition rejects a condition reading an
	// attribute namespace outside the edition's request-context predicate
	// allowlist.
	CodeAttributeNamespaceNotInEdition = "ATTRIBUTE_NAMESPACE_NOT_IN_EDITION"
	// CodeConstructUnruled rejects a construct that no edition ruling covers,
	// on every edition below Enterprise.
	//
	// It is a SEPARATE code from the two above, and the separation is the
	// point. Those two say "your edition does not carry this", which is a
	// statement about a decision somebody made. This one says "nobody has
	// decided", which is a statement about a gap in the ladder - and the two
	// have different audiences: the first is an upgrade conversation and the
	// second is a question for whoever owns the PRD. Folding them would make
	// an unruled construct indistinguishable from a ruled exclusion, which is
	// how a boundary set by accident becomes product policy.
	CodeConstructUnruled = "CONSTRUCT_HAS_NO_EDITION_RULING"
	// CodeBlanketPermission rejects a permission that grants EVERY action to
	// the whole organization with no condition and no resource scope: the
	// shape the shadow harness compiles to stand in for the legacy substrate's
	// absence of any gate (shadow.BaselinePermissionID), whose own description
	// says it "must not survive plane cutover". In a production document it is
	// a grant that permits every action registered AFTER it, silently, which
	// is the opposite of a registry. A baseline is written per action
	// (authoringcatalog.BaselinePermissionPack) so that it stops covering an
	// action the day the action leaves the catalog.
	CodeBlanketPermission = "BLANKET_PERMISSION"

	// THE SCOPES A CONTROL BINDS ON (#4371). `binds_on` absent binds a control
	// on every scope, as every document before it did; present, it names the
	// scopes, and activation leaves the control out everywhere else, which is
	// the same as withdrawing it there. Each code below is a way a list could
	// mean something its author did not write.
	//
	// CodeBindsOnEmpty refuses `binds_on: []`. Absent is the only way to say
	// "everywhere"; an empty list would otherwise mean "nowhere", which removes
	// a constraint from every scope, and it round-trips through an omitempty
	// encoding as absent, which means the opposite.
	CodeBindsOnEmpty = "BINDS_ON_EMPTY"
	// CodePlaneNotDeclared refuses a scope this deployment does not enforce:
	// a typo, a two-phase plane named without its phase (`mcp` for
	// `mcp:request`), or a name that is not the engine's own. A scope nothing
	// decides on is a control scoped to nowhere.
	CodePlaneNotDeclared = "PLANE_NOT_DECLARED"
	// CodeActionNotPresentedOnPlane refuses a scope that presents none of the
	// actions the selector reaches (a tool.call control scoped to
	// openai_compatible). The control could never be reached there, so the
	// entry is a mistake that reads as a scope.
	CodeActionNotPresentedOnPlane = "ACTION_NOT_PRESENTED_ON_PLANE"
	// CodeBindsOnDuplicatePlane refuses a scope named twice. It changes
	// nothing the engine does, and it is refused rather than folded because a
	// repeated entry is usually a second scope mistyped as the first.
	CodeBindsOnDuplicatePlane = "BINDS_ON_DUPLICATE_PLANE"
	// CodeBindsOnMCPResponse WARNS that an approval requirement binds on the
	// MCP response pass - by naming mcp:response, or by leaving binds_on
	// absent - on an action that pass presents (tool.call). The response pass
	// has no approval hold, so there the challenge is refused
	// approval_required rather than held: an approved tool call runs, and its
	// response is then refused. It is a warning and not a refusal, because
	// absent is what every document before #4371 means and must stay
	// publishable; binds_on: ["mcp:request"] (or the planes that hold) says
	// where the author means it.
	CodeBindsOnMCPResponse = "BINDS_ON_MCP_RESPONSE"
	// CodeBindsOnOrchestratorRequestNoHold WARNS that an approval requirement
	// binds on the orchestrator request plane - by naming orchestrator_request,
	// or by leaving binds_on absent - on an action it presents
	// (/api/v1/process as llm.completion, /api/v1/plan/execute as
	// agent.invoke). Neither route can hold an approval, so there the
	// challenge is refused approval_required rather than held. A warning, not a
	// refusal, for the reason CodeBindsOnMCPResponse gives. It replaces
	// BINDS_ON_WCP_ROUTE_SEAM, which warned only on an explicit wcp while the
	// routes decided under wcp's scope (#4249 row 5706695827).
	CodeBindsOnOrchestratorRequestNoHold = "BINDS_ON_ORCHESTRATOR_REQUEST_NO_HOLD"
	// CodeBindsOnMapNoHold WARNS that an approval requirement binds on the
	// multi-agent plane - by naming map, or by leaving binds_on absent - on an
	// action it presents (llm.completion, tool.call). Since #4382 every
	// multi-agent step is decided, and a challenge there is WITHHELD as
	// approval_requires_durable_record: the step never runs and nothing is
	// held. No plane holds a multi-agent step's approval in any mode: confirm
	// and step mode hold a step through a gate override that asks no policy
	// (workflow_control GateOverride), and the one policy decision those modes
	// make, when the released step runs, refuses a challenge approval_required.
	// A warning, not a refusal, for the reason CodeBindsOnMCPResponse
	// gives (#4249 row 5774872368, which spells it BINDS_ON_MAP).
	CodeBindsOnMapNoHold = "BINDS_ON_MAP_NO_HOLD"
	// CodeDetectorControlUnboundOnPlanes WARNS that a control reading a
	// registry detector binds on scopes that do not run any registry detector
	// (#4249 row 5674230432): activation leaves it off each of them rather than
	// decide it unknown there. The scopes are the ones binds_on names, or every
	// scope presenting a selected action when binds_on is absent, and WHICH
	// ones run no detector is derived from the census by
	// legacycompile.ScopeDetectorJudge - never listed here. It is five planes,
	// not the three an enforcement reader expects: the two operator tools,
	// policy_simulation and policy_test, have no census row either, and no
	// anchored seam activates an organization document on them.
	CodeDetectorControlUnboundOnPlanes = "DETECTOR_CONTROL_UNBOUND_ON_PLANES"
	// CodeDetectorControlBindsNowhere REFUSES a control reading a registry
	// detector whose binds_on names only scopes that do not run any registry
	// detector: it would bind nowhere, which the author cannot have meant.
	CodeDetectorControlBindsNowhere = "DETECTOR_CONTROL_BINDS_NOWHERE"

	// CodeSystemControlsOutsideOrganization refuses a system_controls section on
	// a document that is not the organization's: only an organization controls
	// the shipped set it runs under (PRD v11 §1.5).
	CodeSystemControlsOutsideOrganization = "SYSTEM_CONTROLS_OUTSIDE_ORGANIZATION"
	// CodeSystemControlUnknown refuses an entry naming no shipped system control.
	CodeSystemControlUnknown = "SYSTEM_CONTROL_UNKNOWN"
	// CodeSystemControlDuplicate refuses a control named twice.
	CodeSystemControlDuplicate = "SYSTEM_CONTROL_DUPLICATE"
	// CodeSystemControlMalformed refuses an entry that does not say exactly one
	// thing: disabled, or a replacement action an organization may assign.
	CodeSystemControlMalformed = "SYSTEM_CONTROL_MALFORMED"
	// CodeSystemControlNotReactionable refuses a replacement action on a shipped
	// dynamic control, which v11 lets an organization disable but not re-action.
	CodeSystemControlNotReactionable = "SYSTEM_CONTROL_NOT_REACTIONABLE"
	// CodeSystemControlForcedOnScope WARNS that an entry disables or re-actions
	// a shipped control on a scope that forces an action on its category, where
	// the entry is not applied (#4259): the cowork ingest storage plane masks
	// every PII category before it stores content, so a document cannot let raw
	// PII reach storage. It is a warning and not a refusal because the entry is
	// plane-global and legitimate on every other plane it reaches (PRD v11
	// §1.5), and the upgrade import proposes such entries from legacy disables.
	CodeSystemControlForcedOnScope = "SYSTEM_CONTROL_FORCED_ON_SCOPE"
)

// CodeCatalogIsFixture is the ACTIVATION refusal for a fixture catalog. It is
// not a save-time check - a fixture vocabulary may validate and publish, so the
// conformance corpus and the editor's own tests keep working - and so it is not
// in the declared check table; it is the code ErrCatalogIsFixture carries.
const CodeCatalogIsFixture = "CATALOG_IS_FIXTURE"

// CheckDeclaration is one declared save-time check. Keeping the set as data
// rather than as a switch is what lets a test enumerate it, assert every code
// has a case that fires and a mutant that kills the case, and assert that a
// code cannot be added without a description an operator can read.
type CheckDeclaration struct {
	Code     string   `json:"code"`
	Severity Severity `json:"severity"`
	// Summary is rendered verbatim by a portal beside the offending policy. It
	// says what was refused, not what the implementation did.
	Summary string `json:"summary"`
	// FromPDP marks a check the deterministic PDP owns and this layer relays.
	// A relayed check is not reimplemented here.
	FromPDP bool `json:"from_pdp"`
}

// declaredChecks is the complete active save-time check set.
var declaredChecks = []CheckDeclaration{
	// Relayed from the PDP's own authoring validator. These are listed rather
	// than reimplemented, and the list is held to pdp.AllRules by a test, so a
	// rule added there that nothing relays fails a named assertion instead of
	// becoming a rejection with no description.
	{pdp.RuleAuthorityFromUntrusted, SeverityReject, "Caller-supplied input may be bounded against a literal, never compared against a trusted term: that reads as \"allow if the requester says so\".", true},
	{pdp.RuleFieldNotInSchema, SeverityReject, "A condition references an attribute that is not declared in the document's attribute schema.", true},
	{pdp.RulePermissionEmitsDeny, SeverityReject, "A permission policy can only widen. It cannot attach obligations and cannot declare a break-glass pierce.", true},
	{pdp.RuleConstraintObligations, SeverityReject, "A constraint policy can only restrict. Split it into a constraint and a requirement that share the condition.", true},
	{pdp.RuleInspectionGrants, SeverityReject, "An inspection policy cannot grant, cannot be mandatory, and cannot attach an obligation whose family can refuse or hold a request.", true},
	{pdp.RuleEmptySelector, SeverityReject, "A selector that names no action, no principal or no obligation does nothing.", true},
	{pdp.RuleApprovalUnsatisfiable, SeverityReject, "An approval clause needs a positive quorum and at least one well-formed eligible group.", true},
	{pdp.RuleOrgPolicyPiercesSystem, SeverityReject, "Break-glass piercing is declared by the authority that owns the constraint, and an organization root cannot declare it.", true},
	{pdp.RuleMalformedCondition, SeverityReject, "A condition, obligation or authority is structurally malformed.", true},
	{pdp.RuleDuplicatePolicyID, SeverityReject, "A policy identifier appears more than once, so \"which policy decided this\" would be ambiguous.", true},
	{pdp.RuleObligationSourceNotItsPolicy, SeverityReject, "An obligation names another policy as its source. The source of an obligation is the policy that attaches it, so copy the policy with its own identifier on every obligation it carries.", true},
	{pdp.RuleRootMismatch, SeverityReject, "A policy declares a different authority root from the document that carries it.", true},
	{pdp.RulePoolNotInteractive, SeverityReject, "Every eligible group of this approval resolves in a realm where no person can answer, so the challenge could only expire.", true},
	{pdp.RuleAbsenceNotHandled, SeverityReject, "A condition over an optional attribute must say what absence means, and absence of caller-supplied data is always unknown.", true},
	{pdp.RuleMalformedIdentifier, SeverityReject, "A policy names an identifier that is not well formed - for a principal that includes a type outside the six canonical subject types.", true},
	{pdp.RuleIdentifierWrongKind, SeverityReject, "A policy names an identifier of the wrong kind for the field: a scope names principals and groups, pierceable_by names groups, and an action selector names actions.", true},
	{pdp.RuleAssuranceUnknown, SeverityReject, "The assurance class is not one of enforcement, gating_risk or advisory.", true},
	{pdp.RuleAssuranceOnPermission, SeverityReject, "A permission declares an assurance class, and only a control that restricts or inspects has a failure behaviour to declare.", true},
	{pdp.RuleAssuranceMismatch, SeverityReject, "The declared assurance class contradicts what the engine does when this control cannot be evaluated: an advisory control cannot deny, and a control that fails closed is enforcement or gating_risk.", true},

	// Owned by this layer. Each needs the registry, the publication actors or
	// a cross-policy view, none of which a single compiled document has.
	{CodeActionNotRegistered, SeverityReject, "The action selector names an action that is not in the action registry.", false},
	{CodeSelectorMatchesNoRegisteredAction, SeverityReject, "The action selector requires a tag combination that no registered action carries, so it governs nothing.", false},
	{CodeArgumentNotInActionSchema, SeverityReject, "A condition reads a caller argument that is not in the declared argument schema of every action this policy reaches.", false},
	{CodeLevelNotDeclared, SeverityReject, "A condition reads a resource hierarchy level that is not declared for every resource type this policy reaches.", false},
	{CodeScopeRequiresRecursion, SeverityReject, "A containment scope is used against a resource type whose hierarchy is not recursive, so the closure is always empty.", false},
	{CodeRealmNotDeclared, SeverityReject, "The policy is scoped to a principal or group in a realm the registry does not declare.", false},
	{CodeGroupScopeWithoutGraph, SeverityWarn, "The policy is scoped to a group in a realm with no group graph, so it can never match. Scope it to the principal instead.", false},
	{CodeObligationConflict, SeverityReject, "Two obligations that will certainly apply together cannot be composed, so this policy would deny at runtime rather than enforce.", false},
	{CodeDisclosureTargetNotALeaf, SeverityReject, "A disclosure transform targets a field that is not a declared payload leaf of any action this policy reaches.", false},
	{CodeConstraintNeverBinds, SeverityReject, "The constraint is structurally incapable of binding, which is a control in name only.", false},
	{CodeDeadPermission, SeverityWarn, "An unconditional non-pierceable constraint of wider reach suppresses this permission entirely, so it can never produce a permit.", false},
	{CodeCatalogDisagreement, SeverityReject, "The registry facts carried in the document disagree with the registry it is being validated against.", false},
	{CodeEnvelopeInvalid, SeverityReject, "The authoring envelope is malformed: check api_version, the document identifier and the version.", false},
	{CodeApproverIsAuthor, SeverityReject, "Publication requires an approver who is not the author.", false},
	{CodeSelfApprovalReasonRequired, SeverityReject, "A self-approved publication states its reason.", false},
	{CodeSelfApprovalReasonWithoutSelfApproval, SeverityReject, "A self-approval reason is refused on a publication another person approved.", false},
	{CodeSystemControlsOutsideOrganization, SeverityReject, "Only an organization's document controls the shipped system controls, and this document is not the organization's.", false},
	{CodeSystemControlUnknown, SeverityReject, "A system control is named that the shipped corpus does not carry. Name it by its corpus identifier, as the shipped posture table lists it.", false},
	{CodeSystemControlDuplicate, SeverityReject, "A system control is named twice, so which of the two entries applies would be ambiguous.", false},
	{CodeSystemControlMalformed, SeverityReject, "A system control entry says exactly one thing: enabled false, which leaves the control out, or a replacement action of block, redact, warn or log.", false},
	{CodeSystemControlNotReactionable, SeverityReject, "A shipped dynamic control can be disabled but not given a replacement action in v11.", false},
	{CodeSystemControlForcedOnScope, SeverityWarn, "This entry disables or re-actions a shipped control on a plane that forces an action on its category, so it is not applied there: the cowork ingest storage plane keeps masking PII before it stores content. The entry applies on every other plane.", false},

	// The edition boundary (#3907, ruled by #3906). These are the only checks
	// here whose outcome depends on the licence rather than on the document,
	// which is why they run in Publish rather than in Validate: an author
	// editing a document must see the same well-formedness answer on every
	// edition, and only the attempt to turn it into a signed artifact is an
	// entitlement question.
	{CodeGroupScopeNotInEdition, SeverityReject, "This edition does not carry the nested group graph a group-scoped policy resolves through. Scope the policy to the principals directly, or to the organization.", false},
	{CodeObligationFamilyNotInEdition, SeverityReject, "This edition does not carry the obligation family this policy attaches.", false},
	{CodeAttributeNamespaceNotInEdition, SeverityReject, "This edition's request-context predicates do not include the attribute namespace this policy reads.", false},
	{CodeConstructUnruled, SeverityReject, "This policy uses a construct that no edition ruling covers. It is reserved to Enterprise until one is made.", false},
	{CodeBlanketPermission, SeverityReject, "This permission grants every action to the whole organization unconditionally, so it would also permit every action registered after it. Name the actions it grants.", false},
	{CodeBindsOnEmpty, SeverityReject, "binds_on is an empty list. Omit binds_on to bind the control on every plane, or name the planes it binds on.", false},
	{CodePlaneNotDeclared, SeverityReject, "binds_on names a plane this deployment does not enforce. Use the plane names the deployment vocabulary lists, such as wcp, map or mcp:request.", false},
	{CodeActionNotPresentedOnPlane, SeverityReject, "binds_on names a plane that presents none of the actions this control selects, so the control could never apply there.", false},
	{CodeBindsOnDuplicatePlane, SeverityReject, "binds_on names the same plane twice.", false},
	{CodeBindsOnMCPResponse, SeverityWarn, "This approval requirement binds on the MCP response pass, which has no approval hold, so a tool call's response is refused as approval_required there rather than held. Name the planes it binds on in binds_on, for example mcp:request on Enterprise, or wcp.", false},
	{CodeBindsOnOrchestratorRequestNoHold, SeverityWarn, "This approval requirement binds on /api/v1/process or /api/v1/plan/execute (the orchestrator_request plane). Those routes cannot hold an approval, so there it is refused as approval_required; only workflow steps are held. Bind it on the planes that hold: wcp for workflow steps, and on Enterprise mcp:request for a tool call and decide.", false},
	{CodeBindsOnMapNoHold, SeverityWarn, "This approval requirement binds on the multi-agent plane (map), which cannot hold an approval: a step it challenges is withheld as approval_requires_durable_record and never runs. No plane holds a multi-agent step's approval: confirm and step mode hold steps by their mode, asking no policy, and refuse a challenged step approval_required. Bind the requirement on the planes that hold (wcp for workflow steps, and on Enterprise mcp:request for a tool call and decide); if a person must gate multi-agent steps, run the plan in confirm or step mode.", false},
	{CodeDetectorControlUnboundOnPlanes, SeverityWarn, "This control reads a registry detector, and some of the planes it binds on do not run any registry detector. The finding names them, derived from the detector census; it does not bind on those planes.", false},
	{CodeDetectorControlBindsNowhere, SeverityReject, "This control reads a registry detector, and binds_on names only planes that do not run any registry detector, so it would bind nowhere. Name a plane that runs registry detectors, such as proxy_request, or omit binds_on.", false},
}

// retiredCheck records a source-specification check that ADR-065 does not
// carry forward, and why. It is data rather than prose so that a test can
// assert every retired code is genuinely absent from the active set: a
// disposition nothing executes is a claim, and the point of recording one is
// that it stops being re-argued from memory.
type retiredCheck struct {
	Code   string
	Reason string
}

var retiredChecks = []retiredCheck{
	{
		Code: "ESCALATE_IN_ALLOW_POSTURE",
		Reason: "The source check warns that an escalating grant on a tool whose posture is already permit is a no-op. " +
			"ADR-065 removes the per-tool unmatched=Permit posture entirely and owns default deny, so there is no allow " +
			"posture for an escalation to be a no-op against. The check is not weakened, it is unreachable.",
	},
	{
		Code: "CEILING_CAPS_PERMIT",
		Reason: "The source check rejects a ceiling whose cap is Permit. An ADR-065 constraint has no verdict field: a " +
			"matched constraint is a deny by construction, so the shape cannot be written. The product intent, a control " +
			"that cannot control, is re-expressed as " + CodeConstraintNeverBinds + " over the shapes that remain expressible.",
	},
	{
		Code: "GRANT_EMITS_DENY",
		Reason: "Re-expressed as " + pdp.RulePermissionEmitsDeny + " and relayed. The name changes with the vocabulary: " +
			"storage, APIs and code use permission and constraint, and the UI may call them grants and ceilings.",
	},
	{
		Code: "SEGMENT_SCOPE_WITHOUT_GRAPH",
		Reason: "Re-expressed as " + CodeGroupScopeWithoutGraph + ". ADR-065 replaces segments with canonical realm-qualified " +
			"groups, and keeps the source disposition of warning rather than rejection.",
	},
	{
		Code: "BINDS_ON_WCP_ROUTE_SEAM",
		Reason: "Re-expressed as " + CodeBindsOnOrchestratorRequestNoHold + ". It warned that an approval requirement " +
			"scoped to wcp also bound /api/v1/process and /api/v1/plan/execute, which decided under wcp's scope and cannot " +
			"hold. The routes decide under their own orchestrator_request plane since #4249 row 5706695827, so wcp is the " +
			"step gate alone, and the warning moved to the plane that cannot hold - including an absent binds_on.",
	},
	{
		Code:   "DEAD_GRANT",
		Reason: "Re-expressed as " + CodeDeadPermission + ", keeping the source disposition of warning rather than rejection.",
	},
}

// AllChecks returns every active declared check, ordered by code.
func AllChecks() []CheckDeclaration {
	out := append([]CheckDeclaration(nil), declaredChecks...)
	sort.Slice(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out
}

// RetiredChecks returns the source-specification checks ADR-065 does not carry
// forward, with the reason each was retired.
func RetiredChecks() map[string]string {
	out := make(map[string]string, len(retiredChecks))
	for _, r := range retiredChecks {
		out[r.Code] = r.Reason
	}
	return out
}

var checkIndex = func() map[string]CheckDeclaration {
	out := make(map[string]CheckDeclaration, len(declaredChecks))
	for _, c := range declaredChecks {
		out[c.Code] = c
	}
	return out
}()

// Finding is one save-time result. It is what a portal renders and what an
// automated caller branches on, so it carries a stable code, a severity, the
// policy it is about and a sentence written for a person.
type Finding struct {
	Code     string   `json:"code"`
	Severity Severity `json:"severity"`
	PolicyID string   `json:"policy_id,omitempty"`
	// Summary is the declared, code-level explanation. It is filled from the
	// declaration table rather than written at the call site so that one code
	// cannot acquire two explanations.
	Summary string `json:"summary"`
	// Detail names the specific offending value. It is the half a person needs
	// in order to fix the policy, and it is deliberately separate from Summary
	// so a portal can group by code without losing the specifics.
	Detail string `json:"detail"`
}

func (f Finding) String() string {
	if f.PolicyID == "" {
		return fmt.Sprintf("%s [%s]: %s", f.Code, f.Severity, f.Detail)
	}
	return fmt.Sprintf("%s [%s] policy %q: %s", f.Code, f.Severity, f.PolicyID, f.Detail)
}

// newFinding builds a finding from the declaration table.
//
// It PANICS on an undeclared code, and that is the point rather than an
// oversight. An undeclared code is unreachable in a built binary because every
// call site passes one of the constants above, so the panic can only fire
// during development, where the alternative is a finding that reaches a portal
// with an empty severity and no explanation. A reason code with nothing behind
// it is exactly the defect this table exists to prevent.
func newFinding(code, policyID, detail string) Finding {
	decl, ok := checkIndex[code]
	if !ok {
		panic(fmt.Sprintf("authoring: reason code %q is not declared in the check table", code))
	}
	return Finding{Code: decl.Code, Severity: decl.Severity, PolicyID: policyID, Summary: decl.Summary, Detail: detail}
}

// Findings is an ordered, complete result set.
type Findings []Finding

// Rejected reports whether any finding blocks the save.
func (f Findings) Rejected() bool {
	for _, x := range f {
		if x.Severity == SeverityReject {
			return true
		}
	}
	return false
}

// Rejections returns only the blocking findings.
func (f Findings) Rejections() Findings {
	var out Findings
	for _, x := range f {
		if x.Severity == SeverityReject {
			out = append(out, x)
		}
	}
	return out
}

// Warnings returns only the non-blocking findings.
func (f Findings) Warnings() Findings {
	var out Findings
	for _, x := range f {
		if x.Severity == SeverityWarn {
			out = append(out, x)
		}
	}
	return out
}

// Has reports whether a code is present.
func (f Findings) Has(code string) bool {
	for _, x := range f {
		if x.Code == code {
			return true
		}
	}
	return false
}

// Codes returns the distinct codes present, sorted.
func (f Findings) Codes() []string {
	set := map[string]struct{}{}
	for _, x := range f {
		set[x.Code] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// sorted returns the findings in a stable order so that two runs over one
// document produce the same result set. A validator whose output order depends
// on map iteration cannot be diffed between two saves, which is what the
// portal's dry-run needs to do.
func (f Findings) sorted() Findings {
	out := append(Findings(nil), f...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].PolicyID != out[j].PolicyID {
			return out[i].PolicyID < out[j].PolicyID
		}
		if out[i].Code != out[j].Code {
			return out[i].Code < out[j].Code
		}
		return out[i].Detail < out[j].Detail
	})
	return out
}

// Error renders the blocking findings as one error, or nil if none block.
func (f Findings) Error() error {
	rej := f.Rejections()
	if len(rej) == 0 {
		return nil
	}
	msgs := make([]string, 0, len(rej))
	for _, x := range rej {
		msgs = append(msgs, x.String())
	}
	return fmt.Errorf("authoring: the document was refused:\n  %s", strings.Join(msgs, "\n  "))
}
