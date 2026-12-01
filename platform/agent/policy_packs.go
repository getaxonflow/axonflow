// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"axonflow/platform/agent/fincrime"
	"axonflow/platform/decision/activation"
	"axonflow/platform/decision/contract"
	"axonflow/platform/decision/policypack"
	"axonflow/platform/shared/deploymode"
	"axonflow/platform/shared/edition"
	sharedpolicy "axonflow/platform/shared/policy"
	"axonflow/platform/shared/retiredenv"
)

// INSTALLED POLICY PACKS (PRD v11 §1.9, #4126)
//
// A deployment installs an add-on policy pack by naming it in
// AXONFLOW_POLICY_PACKS. Installing replaces the pack's retired seed script: the
// pack is never written to static_policies. At boot this process loads each
// named pack from the directory the Enterprise image carries them in, compiles
// its detectors into the shared engine's detector layer, and hands the pack to
// the anchored enforcer, which composes its document on every organization root
// beside the baseline pack. The deployment mode's own packs (the industry
// verticals, #4141) join this set: see industryPolicyPacks.

// EnvPolicyPacks names the add-on policy packs this deployment installs,
// comma-separated. Empty installs none.
const EnvPolicyPacks = "AXONFLOW_POLICY_PACKS"

// industryPolicyPacks are the policy packs a deployment mode installs, by the
// industry migration category it applies (#4141, PRD v11 §1.9). A mode that
// applies industry/banking - in-vpc-banking and saas - installs the three
// banking packs whatever AXONFLOW_POLICY_PACKS names. Migration
// industry/banking/402 retires the rows those packs replace, at the same boot,
// so no banking deployment is without the controls between the two.
var industryPolicyPacks = map[string][]string{
	"industry/banking": {"mas-feat", "rbi", "sebi"},
}

// modePolicyPacks are the packs this process's deployment mode installs, and
// the mode, resolved exactly as the migration selector resolves it.
func modePolicyPacks() (string, []string, error) {
	mode, err := resolveDeploymentMode(deploymode.Current())
	if err != nil {
		return "", nil, err
	}
	var out []string
	for _, category := range canonicalDeploymentModes[mode] {
		out = append(out, industryPolicyPacks[category]...)
	}
	return mode, out, nil
}

// policyPackDir is where the Enterprise image carries the policy packs
// (platform/agent/Dockerfile copies ee/policy-packs there). A variable so a test
// can point the loader at the repository's copy.
var policyPackDir = defaultPolicyPackDir

const defaultPolicyPackDir = "/opt/axonflow/policy-packs"

// EnvPolicyPackDir points the agent at another copy of the policy packs: an
// agent built and run outside the image (a host binary) has no
// /opt/axonflow/policy-packs, and an Enterprise build loads its module packs
// at boot (#4828). Operator-set, read once at boot.
//
// IT CHANGES WHERE THE PACKS ARE READ, NEVER HOW THEY ARE VERIFIED. Every pack
// is loaded by policypack.Load whichever directory it comes from: its committed
// document must be exactly what its source compiles to, and the directory's
// pack must name itself and be the pack this binary ships, source for source
// (checkShippedPolicyPack, #4854). A PRODUCTION agent still refuses the
// override and reads only the image's packs (#4851 R3).
const EnvPolicyPackDir = "AXONFLOW_POLICY_PACK_DIR"

// resolvePolicyPackDir applies EnvPolicyPackDir on an Enterprise build: it
// refuses a value that is not an existing directory, refuses any directory
// but the image's on a production agent, and logs the directory the packs are
// read from. A Community build ignores the setting.
func resolvePolicyPackDir() error {
	// Only the Enterprise agent loads module packs; a Community build keeps
	// main's behaviour, the setting unread (#4851 R3).
	if edition.Current != edition.Enterprise {
		return nil
	}
	if v := strings.TrimSpace(os.Getenv(EnvPolicyPackDir)); v != "" {
		// A production agent reads its packs only from the image. The packs
		// are verified for internal consistency, not against a digest the
		// binary carries, so a coherently edited pack in another directory
		// would load: production refuses the override instead (#4851 R3).
		if v != defaultPolicyPackDir && isExplicitProduction(os.Getenv("ENVIRONMENT")) {
			return fmt.Errorf("%s=%q: a production agent reads its policy packs only from the image's %s; unset %s", EnvPolicyPackDir, v, defaultPolicyPackDir, EnvPolicyPackDir)
		}
		info, err := os.Stat(v)
		if err != nil || !info.IsDir() {
			return fmt.Errorf("%s=%q is not a directory the agent can read: %v", EnvPolicyPackDir, v, err)
		}
		policyPackDir = v
	}
	log.Printf("Policy packs are read from %s", policyPackDir)
	return nil
}

// installedPolicyPacks are the packs this process installed at boot, and
// installedPackDetectors their detectors compiled for the shared engine. Both
// are set once by installPolicyPacks, before the engine and the enforcer that
// read them are built.
var (
	installedPolicyPacks      []*policypack.Pack
	installedPackDetectors    []sharedpolicy.CompiledPolicy
	installedFincrimeRegistry *fincrime.Registry
	// installedPaymentExceptionPack is carried by the Enterprise image but is
	// never composed deployment-wide. The authenticated org+tenant module
	// projection resolves it per request.
	installedPaymentExceptionPack     *policypack.Pack
	instantiatedPaymentExceptionPack  *activation.InstalledPack
	installedSupportRefundPack        *policypack.Pack
	instantiatedSupportRefundPack     *activation.InstalledPack
	instantiatedDeploymentPolicyPacks []activation.InstalledPack
)

// installPolicyPacks loads the installed packs and compiles their detectors, or
// says why this process must not start.
func installPolicyPacks() error {
	if err := resolvePolicyPackDir(); err != nil {
		return err
	}
	packs, err := loadInstalledPolicyPacks()
	if err != nil {
		return err
	}
	detectors, err := sharedpolicy.CompileInstalledDetectors(packs)
	if err != nil {
		return fmt.Errorf("%s: %w", EnvPolicyPacks, err)
	}
	var paymentPack *policypack.Pack
	var supportRefundPack *policypack.Pack
	if edition.Current == edition.Enterprise {
		paymentPack, err = loadPolicyPack("payment-exception")
		if err != nil {
			return fmt.Errorf("payment_exception module policy: %w", err)
		}
		supportRefundPack, err = loadPolicyPack("support-refund")
		if err != nil {
			return fmt.Errorf("support_refund module policy: %w", err)
		}
	}
	var fincrimeRegistry *fincrime.Registry
	for _, p := range packs {
		if p.Source.ID != "fincrime" {
			continue
		}
		if p.Source.Version != 3 || os.Getenv("AXONFLOW_FINCRIME_EXPECTED_VERSION") != "3" {
			return fmt.Errorf("fincrime: v3 requires AXONFLOW_FINCRIME_EXPECTED_VERSION=3; review the action registry and organization overrides before upgrading")
		}
		path := os.Getenv("AXONFLOW_FINCRIME_REGISTRY_FILE")
		if path == "" {
			return fmt.Errorf("fincrime: AXONFLOW_FINCRIME_REGISTRY_FILE is required for v3")
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("fincrime: read action registry: %w", err)
		}
		fincrimeRegistry, err = fincrime.ParseRegistry(raw)
		if err != nil {
			return err
		}
	}
	// #4706: the Korean AI governance pack's version pin and operator profile.
	if err := installKRAIGovernance(packs); err != nil {
		return err
	}
	// #4708: the prepaid payment risk pack's version pin and operator profile.
	if err := installPrepaidPaymentRisk(packs); err != nil {
		return err
	}
	// #4707: the voice risk signal overlay's version pin and operator profile.
	if err := installVoiceRiskSignal(packs); err != nil {
		return err
	}
	installedPolicyPacks, installedPackDetectors = packs, detectors
	installedFincrimeRegistry = fincrimeRegistry
	installedPaymentExceptionPack = paymentPack
	installedSupportRefundPack = supportRefundPack
	for _, p := range packs {
		log.Printf("✅ [POLICY-PACK] installed %s v%d: %d detector(s) (PRD v11 §1.9)", p.Source.ID, p.Source.Version, len(p.Source.Detectors))
	}
	return nil
}

// instantiatePolicyPacks instantiates the installed packs for the realms this
// deployment's identity plane mints principals in, resolving the deployment
// vocabulary for that alone: which realms a person can answer in is settled by
// the identity bootstrap, which has run when the enforcer is installed.
func instantiatePolicyPacks(packs []*policypack.Pack) ([]activation.InstalledPack, error) {
	// #4708: the per-tenant prepaid-payment-risk pack is instantiated with the
	// deployment's packs. The first call here is the enforcer's install
	// (installAnchoredEnforcer), after the identity bootstrap has settled the
	// realms, so a pack that cannot be instantiated refuses the process at
	// boot rather than answering 503 on its first covered request. Built once
	// and kept; a no-op when the pack is not installed.
	if err := instantiatePrepaidPaymentRiskAtBoot(); err != nil {
		return nil, err
	}
	// #4707: the voice-risk-signal overlay, the same way.
	if err := instantiateVoiceRiskSignalAtBoot(); err != nil {
		return nil, err
	}
	return instantiatePacksForDeployment(packs)
}

// instantiatePacksForDeployment is instantiatePolicyPacks' own work: the given
// packs, instantiated for the deployment's realms.
func instantiatePacksForDeployment(packs []*policypack.Pack) ([]activation.InstalledPack, error) {
	if len(packs) == 0 {
		return nil, nil
	}
	snap, err := resolveDeploymentVocabulary()
	if err != nil {
		return nil, fmt.Errorf("%s: instantiating the installed policy packs needs the deployment vocabulary: %w", EnvPolicyPacks, err)
	}
	installed, err := activation.InstallPacks(snap, packs)
	if err != nil {
		return nil, fmt.Errorf("%s (%s §1.9): %w", EnvPolicyPacks, retiredenv.PRD, err)
	}
	return installed, nil
}

// deploymentWidePolicyPacks are the installed packs every organization root
// composes. The outcome-module packs, the kr-ai-governance pack (#4706) and the
// prepaid-payment-risk pack (#4708) are resolved per request for the
// organization and tenant that activates them (resolveOutcomeModulePolicy),
// never composed deployment-wide; so is the voice-risk-signal overlay (#4707).
func deploymentWidePolicyPacks(packs []*policypack.Pack) []*policypack.Pack {
	out := make([]*policypack.Pack, 0, len(packs))
	for _, p := range packs {
		if p.Source.ID != "payment-exception" && p.Source.ID != "support-refund" && p.Source.ID != "kr-ai-governance" && p.Source.ID != "prepaid-payment-risk" && p.Source.ID != "voice-risk-signal" {
			out = append(out, p)
		}
	}
	return out
}

func loadPolicyPack(name string) (*policypack.Pack, error) {
	dir := filepath.Join(policyPackDir, name)
	source, err := os.ReadFile(filepath.Join(dir, "pack.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("image carries no such pack %q", name)
		}
		return nil, fmt.Errorf("read %s source: %w", name, err)
	}
	committed, err := os.ReadFile(filepath.Join(dir, "document.json"))
	if err != nil {
		return nil, fmt.Errorf("read %s committed document: %w", name, err)
	}
	pack, err := policypack.Load(source, committed)
	if err != nil {
		return nil, err
	}
	if pack.Source.ID != name {
		return nil, fmt.Errorf("the pack in that directory is %q, not %q", pack.Source.ID, name)
	}
	if err := checkShippedPolicyPack(pack); err != nil {
		return nil, err
	}
	return pack, nil
}

// shippedPackPin is what the binary knows about a pack it ships: its version
// and the digest of its source (#4854). The committed document is not pinned
// apart: policypack.Load already requires it to be exactly what the source
// compiles to, by this binary's compiler.
type shippedPackPin struct {
	Version      int
	SourceDigest string
}

// policyPackSourceDigest is the pinned digest of a pack's decoded source:
// independent of formatting, sensitive to every field.
func policyPackSourceDigest(src *policypack.Source) (string, error) {
	return contract.ExactDigest(src)
}

// checkShippedPolicyPack refuses a pack this binary does not ship, or one
// whose source is not the shipped one, wherever it was read from: the image's
// directory included (#4854). policypack.Load checks a pack only against
// itself, so a pack edited coherently (source changed, document re-rendered)
// would otherwise load.
func checkShippedPolicyPack(pack *policypack.Pack) error {
	pin, ok := shippedPolicyPackPins[pack.Source.ID]
	if !ok {
		return fmt.Errorf("the binary ships no pack %q", pack.Source.ID)
	}
	digest, err := policyPackSourceDigest(&pack.Source)
	if err != nil {
		return fmt.Errorf("pack %q: %w", pack.Source.ID, err)
	}
	if digest != pin.SourceDigest || pack.Source.Version != pin.Version {
		return fmt.Errorf("pack %q is not the one this binary ships (source %s v%d, shipped %s v%d)",
			pack.Source.ID, digest, pack.Source.Version, pin.SourceDigest, pin.Version)
	}
	return nil
}

// loadInstalledPolicyPacks reads EnvPolicyPacks and loads each named pack, or
// says why this process must not start.
//
// The deployment mode's own packs (industryPolicyPacks) join the names the
// variable gives, and a pack both name is installed once.
//
// It refuses, naming the variable (or the mode) and PRD §1.9:
//   - any value on a Community build, and a mode that installs packs on one,
//     because the packs are Enterprise add-ons and a Community image carries none;
//   - a name the image carries no pack for, and a name given twice;
//   - a pack whose committed document is not what its source compiles to
//     (policypack.Load), so a hand-edited document cannot be installed.
func loadInstalledPolicyPacks() ([]*policypack.Pack, error) {
	raw := strings.TrimSpace(os.Getenv(EnvPolicyPacks))
	mode, byMode, err := modePolicyPacks()
	if err != nil {
		return nil, err
	}
	if raw == "" && len(byMode) == 0 {
		return nil, nil
	}
	refuse := func(why string) error {
		return fmt.Errorf("%s=%q %s (%s §1.9): unset it, or name only packs this image carries", EnvPolicyPacks, raw, why, retiredenv.PRD)
	}
	if edition.Current != edition.Enterprise {
		if raw == "" {
			return nil, fmt.Errorf("DEPLOYMENT_MODE=%q installs the industry policy packs %v, and a %s build carries none (%s §1.9): run an Enterprise image in this mode",
				mode, byMode, edition.Current, retiredenv.PRD)
		}
		return nil, refuse(fmt.Sprintf("installs an Enterprise add-on policy pack on a %s build, which carries none", edition.Current))
	}
	seen := map[string]bool{}
	var names []string
	for _, n := range strings.Split(raw, ",") {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if seen[n] {
			return nil, refuse(fmt.Sprintf("names the pack %q twice", n))
		}
		seen[n] = true
		names = append(names, n)
	}
	// The mode's packs join what the operator named; a pack both name is one install.
	for _, n := range byMode {
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	sort.Strings(names)
	packs := make([]*policypack.Pack, 0, len(names))
	for _, n := range names {
		// A name is one path segment, and it is the pack's own id: a name that
		// could climb out of the pack directory is not a pack name.
		if n != filepath.Base(n) || strings.ContainsAny(n, `/\`) {
			return nil, refuse(fmt.Sprintf("names %q, which is not a pack name", n))
		}
		p, err := loadPolicyPack(n)
		if err != nil {
			return nil, refuse(fmt.Sprintf("names %q, which does not load: %v", n, err))
		}
		packs = append(packs, p)
	}
	return packs, nil
}
