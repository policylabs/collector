// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package filters

import (
	"slices"

	"github.com/policylabs/attestation"
)

// gitCommitAlgorithm is in-toto's name for the id of a git commit.
const gitCommitAlgorithm = "gitCommit"

// SubjectHashMatcher keeps the attestations with a subject that matches one
// of the sets of digests.
type SubjectHashMatcher struct {
	HashSets []map[string]string

	// GitDigestEquivalence matches the id of a git object with the plain
	// hash it is: a commit looked for as sha1 and stated as gitCommit, or
	// the reverse (see attestation.EquivalentDigestAlgorithms).
	GitDigestEquivalence bool
}

// NewSubjectHashMatcher returns the matcher of the digests of the subjects
// asked of a repository, honoring what the fetch options say of how digests
// are compared.
func NewSubjectHashMatcher(subjects []attestation.Subject, opts attestation.FetchOptions) *SubjectHashMatcher {
	sm := &SubjectHashMatcher{
		HashSets:             make([]map[string]string, 0, len(subjects)),
		GitDigestEquivalence: opts.GitDigestEquivalence,
	}
	for _, s := range subjects {
		if s == nil {
			continue
		}
		sm.HashSets = append(sm.HashSets, s.GetDigest())
	}
	return sm
}

func (sm *SubjectHashMatcher) Matches(att attestation.Envelope) bool {
	if att.GetStatement() == nil {
		return false
	}

	opts := attestation.DigestMatchOptions{GitDigestEquivalence: sm.GitDigestEquivalence}
	for _, sb := range att.GetStatement().GetSubjects() {
		if sb.GetDigest() == nil {
			continue
		}

		// A set matches when every algorithm it has in common with the
		// subject agrees and one at least does: an attestation cannot
		// dodge a stronger hash by leaving the algorithm out.
		for _, hs := range sm.HashSets {
			if attestation.DigestSetsMatch(hs, sb.GetDigest(), opts) {
				return true
			}
		}
	}

	return false
}

// CommitIDs returns the ids of the git commits among the digests of the
// subjects, each once and sorted: for the repositories that hold evidence
// commit by commit and are asked for one commit at a time. A gitCommit
// digest is one, and so is a plain sha1 or sha256 of a full length: asked
// of a source that knows only commits, it can be nothing else. This is how
// the source is asked, not what matches: what it returns is still compared
// with the subjects as the fetch options say.
func CommitIDs(subjects []attestation.Subject) []string {
	ids := []string{}
	for _, s := range subjects {
		if s == nil {
			continue
		}
		for algo, value := range s.GetDigest() {
			if value == "" || slices.Contains(ids, value) {
				continue
			}
			if algo == gitCommitAlgorithm || slices.Contains(attestation.EquivalentDigestAlgorithms(algo, value), gitCommitAlgorithm) {
				ids = append(ids, value)
			}
		}
	}
	slices.Sort(ids)
	return ids
}
