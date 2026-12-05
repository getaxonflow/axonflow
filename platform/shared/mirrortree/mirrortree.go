// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

// Package mirrortree tells a source guard which tree it is reading: the
// enterprise checkout, or the community mirror the sync produces from it.
//
// THE RULE FOR A GUARD THAT READS ENTERPRISE FILES. The community sync strips
// ee/ and every enterprise-constrained file, so a guard that scans them has
// nothing to read on the mirror. Such a guard:
//
//  1. calls Classify, never a bare "ee/ is absent" check. Classify answers
//     Mirror only on the sync's POSITIVE witnesses, and returns an error for a
//     checkout that is missing ee/ without being the mirror. The guard FAILS on
//     that error: a deleted or unreachable directory must never pass as "the
//     mirror".
//  2. on the mirror, leaves out of scope only the files the sync strips, and
//     still asserts at least one non-empty check over the files that remain
//     (a count above zero), so it cannot go vacuous there.
//  3. on the enterprise checkout, keeps its full scope.
package mirrortree

import (
	"fmt"
	"os"
	"path/filepath"
)

// Tree is the kind of checkout a guard is reading.
type Tree int

const (
	// Enterprise is the full checkout: ee/ is present.
	Enterprise Tree = iota
	// Mirror is the community mirror (or a staged copy of it).
	Mirror
)

// Witnesses are the sync's own contract (sync-community-repo.yml, asserted by
// scripts/ci/simulate-community-mirror.sh step 5): test-community.yml is
// re-included by name; test.yml and the sync workflow itself are excluded.
const (
	witnessIncluded  = ".github/workflows/test-community.yml"
	witnessExcluded1 = ".github/workflows/test.yml"
	witnessExcluded2 = ".github/workflows/sync-community-repo.yml"
)

// Classify reports which tree root is. With ee/ present it is Enterprise. With
// ee/ absent it is Mirror only when all three witnesses agree; otherwise it is
// an error, which the calling guard must treat as a failure.
func Classify(root string) (Tree, error) {
	_, err := os.Stat(filepath.Join(root, "ee"))
	switch {
	case err == nil:
		return Enterprise, nil
	case !os.IsNotExist(err):
		return 0, fmt.Errorf("mirrortree: stat %s/ee: %w", root, err)
	}
	if _, err := os.Stat(filepath.Join(root, witnessIncluded)); err != nil {
		return 0, fmt.Errorf("mirrortree: ee/ is absent under %s, but %s is not there either, so this is not the community mirror: %w", root, witnessIncluded, err)
	}
	for _, w := range []string{witnessExcluded1, witnessExcluded2} {
		if _, err := os.Stat(filepath.Join(root, w)); err == nil {
			return 0, fmt.Errorf("mirrortree: ee/ is absent under %s, but %s is present, so this is an enterprise checkout with ee/ missing, not the community mirror", root, w)
		} else if !os.IsNotExist(err) {
			return 0, fmt.Errorf("mirrortree: stat %s: %w", w, err)
		}
	}
	return Mirror, nil
}
