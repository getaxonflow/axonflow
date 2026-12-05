// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package processlicence

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"axonflow/platform/shared/mirrortree"
)

// directKeyReaders is every production file that reads AXONFLOW_LICENSE_KEY
// directly, each with why it may (ADR-076 §1, E1c-1). A licence decision made
// from the raw variable is invisible to the AWS Marketplace source, so a NEW
// direct reader fails this census until it is either routed through the
// licence package's readers (which consult this package first) or added here
// with its reason.
var directKeyReaders = map[string]string{
	"platform/agent/license/tier_read.go":                      "the seam itself: ReadCurrentTier consults the process licence first, then reads the key",
	"ee/platform/agent/license/tier_read.go":                   "the enterprise twin of the seam (byte-identical apart from its build tag)",
	"platform/agent/license/validation.go":                     "IsEnterpriseTier: consults the process licence first, then the key",
	"ee/platform/agent/license/validation.go":                  "the enterprise twin of IsEnterpriseTier",
	"platform/agent/license/license.go":                        "Community build only (!enterprise), where the Marketplace source cannot activate",
	"platform/agent/run.go":                                    "the boot licence branch: the Marketplace branch runs before the key branch and replaces it",
	"platform/agent/admission_wiring.go":                       "admission.ProcessLicenceFingerprint(key): the process licence's fingerprint first, the key's otherwise",
	"platform/orchestrator/admission_wiring.go":                "admission.ProcessLicenceFingerprint(key): the same helper as the agent",
	"platform/orchestrator/llm/license_gating_enterprise.go":   "key-path init(); the Marketplace path installs the resolved tier via InstallResolvedTier after boot",
	"platform/orchestrator/media/license_gating_enterprise.go": "key-path init(); the Marketplace path installs the resolved tier via InstallResolvedTier after boot",
	"platform/orchestrator/run.go":                             "the legacy node-enforcement heartbeat's licence hash: a monitor, not a tier decision",
	"platform/gateway-adapters/config.go":                      "a client credential sent to the agent, not a tier read; on Marketplace (no key) the adapters send AXONFLOW_CLIENT_API_KEY instead",
}

func TestDirectLicenceKeyReadersAreCensused(t *testing.T) {
	var found []string
	for _, top := range []string{"platform", "ee"} {
		_ = filepath.WalkDir(filepath.Join(repoRoot, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				switch d.Name() {
				case "node_modules", "testdata", "examples", "runtime-e2e", ".git", "vendor":
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.Contains(path, "keygen") {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil || !strings.Contains(string(b), `Getenv("AXONFLOW_LICENSE_KEY")`) {
				return nil
			}
			rel, _ := filepath.Rel(repoRoot, path)
			found = append(found, filepath.ToSlash(rel))
			return nil
		})
	}
	sort.Strings(found)
	seen := map[string]bool{}
	for _, f := range found {
		seen[f] = true
		if _, ok := directKeyReaders[f]; !ok {
			t.Errorf("%s reads AXONFLOW_LICENSE_KEY directly and is not in the census: route it through the licence package's readers or add it here with its reason (ADR-076 §1)", f)
		}
	}
	mirror := classify(t) == mirrortree.Mirror
	judged := 0
	for f := range directKeyReaders {
		if !seen[f] {
			if _, err := os.Stat(filepath.Join(repoRoot, f)); mirror && os.IsNotExist(err) {
				continue // an enterprise-only file the community sync strips
			}
		}
		judged++
		if !seen[f] {
			t.Errorf("census entry %s no longer reads AXONFLOW_LICENSE_KEY: remove it", f)
		}
	}
	if len(found) == 0 {
		t.Fatal("the census found no readers at all: the walk is broken")
	}
	if judged == 0 {
		t.Fatal("no census entry was judged: the census asserted nothing")
	}
	t.Logf("%d reader(s) found, %d census entries judged", len(found), judged)
}

// keyPresenceReaders is every production file that decides something from
// TierRead.KeyPresent - "was a key verified" - each with how it treats a
// licence resolved from a non-key source (TierRead.Resolved). R3 #4992 B2: a
// reader that keys on KeyPresent alone tells a Marketplace deployment it holds
// no licence. A new one fails here until it handles Resolved and is listed.
var keyPresenceReaders = map[string]string{
	"platform/shared/authoringedition/resolve.go":   "establishmentFor: Resolved is EstablishedByProcessLicence, after KeyPresent",
	"platform/agent/license/admission/admission.go": "licenceState: Resolved is LicenceValid, before the KeyPresent rows",
}

func TestKeyPresenceReadersHandleTheProcessLicence(t *testing.T) {
	seen := map[string]bool{}
	for _, top := range []string{"platform", "ee"} {
		_ = filepath.WalkDir(filepath.Join(repoRoot, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				switch d.Name() {
				case "node_modules", "testdata", "examples", "runtime-e2e", ".git", "vendor":
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil || !strings.Contains(string(b), ".KeyPresent") {
				return nil
			}
			rel, _ := filepath.Rel(repoRoot, path)
			rel = filepath.ToSlash(rel)
			seen[rel] = true
			if _, ok := keyPresenceReaders[rel]; !ok {
				t.Errorf("%s decides from TierRead.KeyPresent and is not in the census: handle TierRead.Resolved (a licence resolved from AWS Marketplace) and add it here", rel)
			} else if !strings.Contains(string(b), ".Resolved") {
				t.Errorf("%s reads KeyPresent but never TierRead.Resolved", rel)
			}
			return nil
		})
	}
	for f := range keyPresenceReaders {
		if !seen[f] {
			t.Errorf("census entry %s no longer reads KeyPresent: remove it", f)
		}
	}
}
