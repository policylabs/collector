// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQueriedAlgorithms(t *testing.T) {
	t.Parallel()
	sha1 := strings.Repeat("a1", 20)
	sha256 := strings.Repeat("b2", 32)
	for _, tc := range []struct {
		name, algo, value string
		equivalence       bool
		want              []string
	}{
		{"a commit", "gitCommit", sha1, true, []string{"gitCommit", "sha1"}},
		{"a sha256 commit", "gitCommit", sha256, true, []string{"gitCommit", "sha256"}},
		{"a tree", "gitTree", sha1, true, []string{"gitTree", "sha1"}},
		{"a sha1 is also asked as a commit", "sha1", sha1, true, []string{"sha1", "gitCommit"}},
		{"a sha256 is asked as it is", "sha256", sha256, true, []string{"sha256"}},
		{"an abbreviated commit", "gitCommit", "a1a1a1a", true, []string{"gitCommit"}},
		{"another algorithm", "sha512", sha256, true, []string{"sha512"}},
		{"a commit, without the equivalence", "gitCommit", sha1, false, []string{"gitCommit"}},
		{"a sha1, without the equivalence", "sha1", sha1, false, []string{"sha1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.want, queriedAlgorithms(tc.algo, tc.value, tc.equivalence))
		})
	}
}
