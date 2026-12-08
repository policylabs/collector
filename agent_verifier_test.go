// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"testing"

	"github.com/policylabs/attestation"
	"github.com/policylabs/signer"
	"github.com/policylabs/signer/options"
	"github.com/stretchr/testify/require"

	"github.com/policylabs/collector/repository"
	"github.com/policylabs/collector/repository/actions"
	"github.com/policylabs/collector/repository/filesystem"
	"github.com/policylabs/collector/repository/git"
	"github.com/policylabs/collector/repository/release"
	"github.com/policylabs/collector/repository/sbomfs"
)

// verifyingRepo is a repository that takes a verifier.
type verifyingRepo struct {
	fakeFetcher
	verifier *signer.Verifier
}

func (r *verifyingRepo) SetVerifier(v *signer.Verifier) { r.verifier = v }

// newTestVerifier returns a verifier that has no sigstore instance, so
// that building it never reaches the network.
func newTestVerifier() *signer.Verifier {
	return signer.NewVerifier(options.WithSigstoreRoots([]byte(`{"roots":[]}`)))
}

// The collectors that verify the bundles they find take a verifier.
var (
	_ repository.BundleVerifier = (*filesystem.Collector)(nil)
	_ repository.BundleVerifier = (*release.Collector)(nil)
	_ repository.BundleVerifier = (*git.Collector)(nil)
	_ repository.BundleVerifier = (*actions.Collector)(nil)
	_ repository.BundleVerifier = (*sbomfs.Collector)(nil)
)

// The agent hands its verifier to the repositories that take one,
// whenever they or the verifier arrive.
func TestAgentDistributesVerifier(t *testing.T) {
	t.Parallel()
	v := newTestVerifier()

	t.Run("repositories given at creation", func(t *testing.T) {
		t.Parallel()
		repo := &verifyingRepo{}
		plain := &fakeFetcher{}
		// The order of the options does not matter.
		_, err := New(WithRepository(repo), WithRepository(plain), WithVerifier(v))
		require.NoError(t, err)
		require.Same(t, v, repo.verifier)
	})

	t.Run("repositories added later", func(t *testing.T) {
		t.Parallel()
		agent, err := New(WithVerifier(v))
		require.NoError(t, err)
		repo := &verifyingRepo{}
		require.NoError(t, agent.AddRepository(repo))
		require.Same(t, v, repo.verifier)
	})

	t.Run("a verifier set later", func(t *testing.T) {
		t.Parallel()
		repo := &verifyingRepo{}
		agent, err := New(WithRepository(repo))
		require.NoError(t, err)
		require.Nil(t, repo.verifier, "no verifier, the repository keeps its default")
		agent.SetVerifier(v)
		require.Same(t, v, repo.verifier)
	})

	var _ attestation.Repository = (*verifyingRepo)(nil)
}

// A collector that reads through the filesystem collector passes the
// verifier down to it.
func TestVerifierReachesFilesystemCollector(t *testing.T) {
	t.Parallel()
	v := newTestVerifier()

	t.Run("release", func(t *testing.T) {
		t.Parallel()
		inner, err := filesystem.New()
		require.NoError(t, err)
		c := &release.Collector{Driver: inner}
		c.SetVerifier(v)
		require.Same(t, v, c.Verifier)
		require.Same(t, v, inner.Verifier)
	})

	t.Run("git", func(t *testing.T) {
		t.Parallel()
		inner, err := filesystem.New()
		require.NoError(t, err)
		c := &git.Collector{FSCollector: inner}
		c.SetVerifier(v)
		require.Same(t, v, inner.Verifier)
	})
}
