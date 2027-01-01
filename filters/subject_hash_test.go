// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package filters

import (
	"testing"

	gointoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"github.com/stretchr/testify/require"

	"github.com/policylabs/collector/envelope/bare"
	"github.com/policylabs/collector/statement/intoto"
)

func TestSubjectHashMatcher(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		hashsets []map[string]string
		getSUT   func(*testing.T) attestation.Envelope
		expect   bool
	}{
		{
			"single-hash",
			[]map[string]string{
				{"sha1": "e67eddfacbd2e8eefec191410bcce469079bc186"},
			},
			func(t *testing.T) attestation.Envelope {
				t.Helper()
				statement := intoto.NewStatement()
				statement.AddSubject(&gointoto.ResourceDescriptor{
					Digest: map[string]string{
						"sha1": "e67eddfacbd2e8eefec191410bcce469079bc186",
					},
				})
				env := &bare.Envelope{Statement: statement}
				return env
			},
			true,
		},
		{
			"single-hash-matches-two-hashes",
			[]map[string]string{
				{"sha1": "e67eddfacbd2e8eefec191410bcce469079bc186"},
			},
			func(t *testing.T) attestation.Envelope {
				t.Helper()
				statement := intoto.NewStatement()
				statement.AddSubject(&gointoto.ResourceDescriptor{
					Digest: map[string]string{
						"sha1":   "e67eddfacbd2e8eefec191410bcce469079bc186",
						"sha256": "8c61b87a505474105dd251fe05ab43c8278675f4667bde245ad89992b926f8f9",
					},
				})
				env := &bare.Envelope{Statement: statement}
				return env
			},
			true,
		},
		{
			"two-hash-matches-two-hashes",
			[]map[string]string{
				{
					"sha1":   "e67eddfacbd2e8eefec191410bcce469079bc186",
					"sha256": "8c61b87a505474105dd251fe05ab43c8278675f4667bde245ad89992b926f8f9",
				},
			},
			func(t *testing.T) attestation.Envelope {
				t.Helper()
				statement := intoto.NewStatement()
				statement.AddSubject(&gointoto.ResourceDescriptor{
					Digest: map[string]string{
						"sha1":   "e67eddfacbd2e8eefec191410bcce469079bc186",
						"sha256": "8c61b87a505474105dd251fe05ab43c8278675f4667bde245ad89992b926f8f9",
					},
				})
				env := &bare.Envelope{Statement: statement}
				return env
			},
			true,
		},
		{
			"two-hash-mismatch-two-hashes",
			[]map[string]string{
				{
					"sha256": "uiuiuiuiuiuiuiuiuiuiuiuiuiuiuiuiuiuiuiuiuiuiuiu",
					"sha1":   "Se67eddfacbd2e8eefec191410bcce469079bc186",
				},
			},
			func(t *testing.T) attestation.Envelope {
				t.Helper()
				statement := intoto.NewStatement()
				statement.AddSubject(&gointoto.ResourceDescriptor{
					Digest: map[string]string{
						"sha1":   "Se67eddfacbd2e8eefec191410bcce469079bc186",
						"sha256": "8c61b87a505474105dd251fe05ab43c8278675f4667bde245ad89992b926f8f9",
					},
				})
				env := &bare.Envelope{Statement: statement}
				return env
			},
			false,
		},
		{
			"three-hashes-matches-two-hashes",
			[]map[string]string{
				{
					"sha1":   "e67eddfacbd2e8eefec191410bcce469079bc186",
					"sha256": "8c61b87a505474105dd251fe05ab43c8278675f4667bde245ad89992b926f8f9",
					"sha512": "5f09223c36eb76fb9beb88372f8a379bc7539de6bc5425e06083550edeb874cb8e7d4805c4f8c5a6218cdff2fd8d2eb56a8059db5b63d012facab9e069f43453",
				},
			},
			func(t *testing.T) attestation.Envelope {
				t.Helper()
				statement := intoto.NewStatement()
				statement.AddSubject(&gointoto.ResourceDescriptor{
					Digest: map[string]string{
						"sha1":   "e67eddfacbd2e8eefec191410bcce469079bc186",
						"sha256": "8c61b87a505474105dd251fe05ab43c8278675f4667bde245ad89992b926f8f9",
					},
				})
				env := &bare.Envelope{Statement: statement}
				return env
			},
			true,
		},
		{
			"one-hash-two-subjects",
			[]map[string]string{
				{
					"sha256": "cdd80609c252ba5336de7033518cfe15f9e466a53c1de14545cc6ec22e56252b",
				},
			},
			func(t *testing.T) attestation.Envelope {
				t.Helper()
				statement := intoto.NewStatement()
				statement.AddSubject(&gointoto.ResourceDescriptor{
					Digest: map[string]string{
						"sha256": "8c61b87a505474105dd251fe05ab43c8278675f4667bde245ad89992b926f8f9",
					},
				})
				statement.AddSubject(&gointoto.ResourceDescriptor{
					Digest: map[string]string{
						"sha256": "cdd80609c252ba5336de7033518cfe15f9e466a53c1de14545cc6ec22e56252b",
					},
				})
				env := &bare.Envelope{Statement: statement}
				return env
			},
			true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			matcher := SubjectHashMatcher{
				HashSets: tc.hashsets,
			}

			require.Equal(t, tc.expect, matcher.Matches(tc.getSUT(t)))
		})
	}
}

func TestSubjectHashMatcherGitDigestEquivalence(t *testing.T) {
	t.Parallel()
	const (
		commit       = "e67eddfacbd2e8eefec191410bcce469079bc186"
		sha256Commit = "8c61b87a505474105dd251fe05ab43c8278675f4667bde245ad89992b926f8f9"
	)
	envelope := func(digest map[string]string) attestation.Envelope {
		statement := intoto.NewStatement()
		statement.AddSubject(&gointoto.ResourceDescriptor{Digest: digest})
		return &bare.Envelope{Statement: statement}
	}

	for _, tc := range []struct {
		name           string
		wanted, stated map[string]string
		// strict is the answer without the equivalence, equivalent with it.
		strict, equivalent bool
	}{
		{"a commit asked as sha1", map[string]string{"sha1": commit}, map[string]string{"gitCommit": commit}, false, true},
		{"a sha1 asked as a commit", map[string]string{"gitCommit": commit}, map[string]string{"sha1": commit}, false, true},
		{"a sha256 commit asked as sha256", map[string]string{"sha256": sha256Commit}, map[string]string{"gitCommit": sha256Commit}, false, true},
		{"a tree asked as sha1", map[string]string{"sha1": commit}, map[string]string{"gitTree": commit}, false, true},
		{"a tree asked as a commit", map[string]string{"gitCommit": commit}, map[string]string{"gitTree": commit}, false, false},
		{"the same algorithm", map[string]string{"gitCommit": commit}, map[string]string{"gitCommit": commit}, true, true},
		{"the same algorithm, another value", map[string]string{"sha1": commit}, map[string]string{"sha1": sha256Commit[:40], "gitCommit": commit}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			subjects := []attestation.Subject{&gointoto.ResourceDescriptor{Digest: tc.wanted}}
			strict := NewSubjectHashMatcher(subjects, attestation.FetchOptions{})
			require.Equal(t, tc.strict, strict.Matches(envelope(tc.stated)))
			equivalent := NewSubjectHashMatcher(subjects, attestation.FetchOptions{GitDigestEquivalence: true})
			require.Equal(t, tc.equivalent, equivalent.Matches(envelope(tc.stated)))
		})
	}
}

func TestCommitIDs(t *testing.T) {
	t.Parallel()
	const (
		commit       = "e67eddfacbd2e8eefec191410bcce469079bc186"
		other        = "a67eddfacbd2e8eefec191410bcce469079bc186"
		sha256Commit = "8c61b87a505474105dd251fe05ab43c8278675f4667bde245ad89992b926f8f9"
	)
	subjects := []attestation.Subject{
		&gointoto.ResourceDescriptor{Digest: map[string]string{"gitCommit": commit, "sha1": commit}},
		&gointoto.ResourceDescriptor{Digest: map[string]string{"sha1": other}},
		&gointoto.ResourceDescriptor{Digest: map[string]string{"sha256": sha256Commit}},
		&gointoto.ResourceDescriptor{Digest: map[string]string{"gitCommit": "e67eddf"}},
		// Not commits: another kind of object, a hash that is not whole,
		// another algorithm.
		&gointoto.ResourceDescriptor{Digest: map[string]string{"gitTree": "b67eddfacbd2e8eefec191410bcce469079bc186"}},
		&gointoto.ResourceDescriptor{Digest: map[string]string{"sha1": "c67eddf"}},
		&gointoto.ResourceDescriptor{Digest: map[string]string{"sha512": sha256Commit}},
		nil,
	}
	require.Equal(t, []string{sha256Commit, other, "e67eddf", commit}, CommitIDs(subjects))
	require.Empty(t, CommitIDs(nil))
}
