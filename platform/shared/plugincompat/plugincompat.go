// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

// Package plugincompat is the single source of truth for the plugin version
// floors and recommendations both planes advertise on /health.
//
// # Why this package exists
//
// The two maps used to be duplicated literals in platform/agent/capabilities.go
// and platform/orchestrator/capabilities.go, and BOTH are served on /health. The
// duplication produced two real incidents:
//
//   - the orchestrator drifted alone (claude-code 1.8.0 while the agent had
//     1.9.0), so the same question got two answers depending on which plane a
//     client asked; and
//   - on the v9.10.0 train NEITHER file was touched, so released plugin versions
//     were advertised nowhere (#2962).
//
// A test comparing the two copies was tried first and is not sufficient. It
// cannot see the second shape at all — two files that agree at a stale value
// agree — and a source-parsing implementation was defeated by four separate
// shapes that compile cleanly, including a decoy map literal earlier in the same
// function. The only durable answer is to stop having two copies.
//
// # What this package does NOT solve
//
// It makes the two planes agree by construction. It does NOT and cannot tell
// anyone that a value has gone stale relative to what is actually published on
// npm / ClawHub / the GitHub marketplace — that is a fact about a registry, not
// about this repository, and no in-repo test can observe it. That check belongs
// to the release runbook.
package plugincompat

// minVersion is the floor each client must meet. Below it a client receives the
// actionable downgrade-warning header on every governed call, so these move only
// on a deliberate compatibility break.
//
// Bumped from {2.0.0, 1.0.0x3} to {2.4.0, 1.4.0x3} during the **v7.9.0
// release-train prep (#2102)**: openclaw 2.0-2.3.x carried bugs we no longer
// support, and claude-code/cursor/codex 1.0-1.3.x predate the v8 list_decisions
// integration. Anything below this floor speaks an out-of-contract version. The
// plugin tags shipped within ~15-30 minutes of the v7.9.0 community sync per the
// release-train order locked at #2047.
//
// The attribution matters and is test-guarded (TestPluginFloorCommentAttribution,
// mirrored in both planes). Two historically false framings have been written here
// before and both are banned by substring: attributing the bump to the v8.0.0
// platform release-train (#2308) rather than v7.9.0, and describing the plugin
// tags as still pending publication. Do not restate either banned wording here
// even to forbid it — the guard is a substring check over this file, so quoting
// the phrase trips it. Describe the property instead, as this paragraph does.
//
// claude-desktop joined the registry in the 9.7.0 release-train. Its floor is
// 0.2.0 rather than 1.4.0/2.4.0 because the desktop proxy's version line started
// at 0.x, and 0.2.0 is the first release whose response redaction goes through
// the authoritative engine.
// n8n and google-adk joined both maps on the 11.0.0 train, and their floor is
// 1.2.0 for a reason worth stating: 1.2.0 is the first release of each that puts
// its own id on the wire (`n8n-plugin/<version>` set once on the n8n credential;
// `google-adk-plugin/<version>` from the ADK MCP helper). A floor below that
// would name versions the platform cannot tell apart from any other caller,
// because they identified themselves as nothing.
//
// What these two entries do NOT do, said plainly so nobody reads more into them:
// neither client reads `/health` back. The claude-code, cursor, codex and
// openclaw plugins compare their own version against these maps and warn; n8n,
// google-adk, litellm and the desktop proxy do not, so for them the entry is an
// advertisement to operators and to the published API documents, not a hint the
// client will act on. That is the same position claude-desktop has held since it
// was added. litellm gets no entry at all: it sends no id of its own, and every
// call it makes reaches the platform as the Python SDK.
var minVersion = map[string]string{
	"openclaw":       "2.4.0",
	"claude-code":    "1.4.0",
	"cursor":         "1.4.0",
	"codex":          "1.4.0",
	"claude-desktop": "0.2.0",
	"n8n":            "1.2.0",
	"google-adk":     "1.2.0",
}

// recommendedVersion is the release selected by the current train for each
// client. Every value must resolve live before the train completes. During the
// release-prep window a value may name an integration package that is explicitly
// scheduled later in the same train; the release manifest must distinguish that
// planned publication from artifacts already live. A client below the
// recommendation keeps working and receives an upgrade hint; the
// MinPluginVersion floor above is what actually gates.
//
// Same attribution as the floor: the original recommended-version bump landed
// during the **v7.9.0 release-train (#2102)**, not the v8.0.0 platform bump
// (#2308) — see PR #2311, which corrected the wording. This block was missed by
// both of the sessions that fixed the floor block above, which is why the guard
// requires the #2102 citation in both. Every plugin tag is live on its registry
// (openclaw on npm + ClawHub, claude-code and cursor on the GitHub marketplace,
// codex on ClawHub).
//
// Release-train history, newest first:
//
//   - the v11.11.0 train recommends Claude Code 1.16.2 (published 2026-12-08
//     on the GitHub marketplace, release v1.16.2), Cursor 1.12.0 (published
//     2026-12-08, release v1.12.0) and Codex 1.12.0 (published 2026-12-08,
//     release v1.12.0 with its install tarball). When the plugin cannot
//     govern a call for a reason the user can fix (unlinked, over a Hosted
//     limit, no active plan), the call runs with a warning instead of being
//     denied, and a local seatbelt keeps blocking catastrophic commands in
//     every mode. Claude Code 1.16.1 and 1.16.2 close two fail-opens in
//     1.16.0: a command too long to check is asked at once instead of timing
//     the hook out, and without jq a line break can no longer hide a second
//     command from the seatbelt. The first v11.11.0 cut recommended Claude
//     Code 1.16.0 with Cursor and Codex at 1.11.0; the re-cut folds these
//     releases in. Every other recommendation and every minimum is unchanged.
//
//   - the v11.8.0 train recommends OpenClaw 2.12.0 (published 2026-12-01 on
//     npm): a failed policy check now asks for approval instead of running
//     the tool, plain http:// to a remote host is refused unless
//     allowInsecureHttpEndpoint is set, and response sizes, deadlines and
//     redirects are bounded. It also moves n8n to 1.3.0 (on npm as latest
//     since 2026-12-01, tag v1.3.0 on main, tarball matching the tag): a
//     policy deny can be branched on, and a missing answer is never read as
//     an allow. Every other recommendation and every minimum is unchanged.
//
//   - the v11.6.0 train recommends OpenClaw 2.11.0, Claude Code 1.15.0,
//     Cursor 1.11.0 and Codex 1.11.0. Each stops sending the retired Plugin
//     Pro licence token (X-License-Token) and drops its purchase path. Hosted
//     ignores that token from 11.6.0 on, so every earlier version keeps
//     working, and no minimum moves. These four are published BEFORE the
//     v11.6.0 deploys (they also work against v11.5.x), so no installed
//     plugin is told to upgrade to a version nobody can install yet. n8n stays at the
//     published 1.2.1 until 1.3.0 is on npm; move it in the same round.
//
//   - the v11.5.0 train reconciles the already-published OpenClaw 2.10.4
//     release and keeps n8n at the verified public 1.2.1 artifact. The tested
//     1.3.0 source is deferred because its canonical npm provenance path
//     requires GitHub OIDC and GitHub Actions is unavailable for this train.
//     No minimum moves and no unpublished package is advertised.
//
//   - the v11.4.0 train recommends the published OpenClaw 2.10.3,
//     Claude Code 1.14.0, Cursor 1.10.0, and Codex 1.10.0 releases.
//     No minimum moves: these are compatible hardening patches.
//
//   - the v11.3.7 compatibility reconciliation moves openclaw 2.10.0 ->
//     2.10.1, claude-desktop 0.4.0 -> 0.4.1, and google-adk 1.3.1 -> 1.4.0.
//     Those public releases completed after the v11.3.6 platform tag. Their
//     production compatibility was verified during the Hosted Starter release
//     train, so the platform recommendation now records the registry truth.
//     No minimum moves: these are compatible hardening and packaging patches,
//     not wire-contract breaks.
//
//   - the 11.3.0 train moves openclaw 2.9.1 -> 2.10.0. It adds the Hosted
//     payment-required Checkout experience while preserving the governed
//     unpaid path. The plugin is published manually after the Community
//     platform release and the staging paid/unpaid proof completes.
//
//   - google-adk 1.3.0 -> 1.3.1 (corrected on the v11.1.0 train). 1.3.0 was
//     NEVER PUBLISHED: its release run failed its runtime e2e, so PyPI has
//     1.0.0, 1.0.2, 1.1.0, 1.2.0 and 1.3.1 and answers 404 for 1.3.0, and the
//     v1.3.1 release notes say 1.3.1 carries every change listed under 1.3.0.
//     v11.0.0 shipped advertising 1.3.0, so `pip install
//     axonflow-google-adk-plugin==1.3.0` found no matching distribution. This
//     map, the test below and both published specs agreed on it, because each
//     compares against the others and none against the registry: the same
//     blind spot as the claude-desktop catch-up below, this time naming a
//     version that does not exist rather than an old one.
//
//   - the 11.0.0 train (#4313) moves four and adds two: openclaw 2.9.0 ->
//     2.9.1, claude-code 1.12.0 -> 1.13.0, cursor 1.8.0 -> 1.9.0 and codex
//     1.8.0 -> 1.9.0; n8n joins at floor 1.2.0, recommended 1.2.1, and
//     google-adk at floor 1.2.0, recommended 1.3.0 (corrected above). This
//     entry was written on the v11.1.0 train: the 11.0.0 prep moved the map
//     without recording it here.
//
//   - the 10.4.0 train moves all five: openclaw 2.8.6 -> 2.9.0
//     (openclaw-plugin#191 + #193), claude-code 1.11.0 -> 1.12.0
//     (claude-plugin#124), cursor 1.7.0 -> 1.8.0 (cursor-plugin#94), codex
//     1.7.0 -> 1.8.0 (codex-plugin#95) and claude-desktop 0.3.2 -> 0.4.0
//     (claude-desktop-plugin#34). Each of those releases carries the client
//     half of the PEP capability handshake: the client declares the obligation
//     types it can DISCHARGE, and a client below the recommended version sends
//     no declaration at all. That is not a refusal today -- an ABSENT header is
//     the legacy caller the platform still serves -- so the floor stays where
//     it is and only the recommendation moves. The bump is written here at
//     PREP, in the release commit, so the release's own images advertise the
//     train's targets; the tags themselves are cut in the release phase, after
//     the community platform release.
//
//   - claude-desktop 0.3.1 -> 0.3.2 (claude-desktop-plugin#26, published
//     2026-07-11, corrected here on the v10.0.0 train). This is a CATCH-UP, not
//     a bump riding a new plugin release: 0.3.2 went live during the 9.10.0
//     development window (published 2026-07-11; v9.10.0 tagged 2026-07-17) and
//     this map was never moved with it, so /health recommended a version older
//     than the one on the registry for five platform releases
//     (9.14.x through 9.19.0). Nothing validates a recommended value against
//     the registry, and the test below pins the same literal, so two files
//     agreed at a stale number and neither could see it. When a plugin
//     publishes, move this map in the same round; when a train opens, re-derive
//     every value from `gh release list` per plugin repo rather than trusting
//     either copy.
//
//   - openclaw 2.8.5 -> 2.8.6 (openclaw-plugin#170/#171/#172, riding the
//     v9.19.0 train): every surface that renders a remote-influenced endpoint
//     or identity string on a terminal sanitises it, so a hostile registrar
//     cannot rewrite the "governance is OFF" warning into a fabricated
//     "governance active" line; and a 403 under onError:"allow" now emits the
//     ungoverned-fail-open notice instead of running governed tools with no
//     signal at all. Below the recommended version both remain unannounced.
//
//   - openclaw 2.8.4 -> 2.8.5 (openclaw-plugin#167/#169, published 2026-07-30):
//     the status surfaces report the endpoint and identity the governance
//     runtime actually uses, a governed call that proceeds because the endpoint
//     is unreachable says so instead of running ungoverned in silence, and an
//     error response's own reason is rendered instead of a bare status line.
//
//   - the 9.11.0 train took claude-code to 1.11.0 and cursor/codex to 1.7.0.
//
//   - the 9.10.0 train (#2919 fleet RBAC per-user identity) moved all four so
//     each sends the per-user token header on every governed surface; below the
//     recommended version a client keeps working but reads the shared-identity
//     zero-rows fallback until upgraded.
var recommendedVersion = map[string]string{
	"openclaw":       "2.12.0",
	"claude-code":    "1.16.2",
	"cursor":         "1.12.0",
	"codex":          "1.12.0",
	"claude-desktop": "0.4.1",
	"n8n":            "1.3.0",
	"google-adk":     "1.4.0",
}

// MinVersions returns the floor map.
//
// A copy, not the map itself: a map is a reference, so handing out the original
// would let any caller — including a JSON encoder's consumer or a future handler
// that "normalises" its input — mutate the source of truth for the whole
// process. The two callers serve it on /health and do not currently write to it;
// that is not a property to depend on.
func MinVersions() map[string]string { return copyOf(minVersion) }

// RecommendedVersions returns the recommendation map, copied for the same reason
// as MinVersions.
func RecommendedVersions() map[string]string { return copyOf(recommendedVersion) }

// IDs returns the client ids both maps carry. Callers that need to cross-check
// against their own registry of known integrations use this rather than ranging
// over one of the maps, so the check does not silently depend on which map was
// picked.
func IDs() []string {
	out := make([]string, 0, len(recommendedVersion))
	for id := range recommendedVersion {
		out = append(out, id)
	}
	return out
}

func copyOf(src map[string]string) map[string]string {
	// make+copy rather than a nil-appended literal: an empty source must yield
	// an empty map, never nil, or the JSON shape changes from {} to null
	// depending on the contents.
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}
