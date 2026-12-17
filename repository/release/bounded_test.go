// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/policylabs/attestation"
	"github.com/stretchr/testify/require"

	"github.com/policylabs/collector/repository/filesystem"
)

const (
	keptAttestation    = "kept.intoto.json"
	skippedAttestation = "huge.intoto.json"
	skippedSignature   = "left-out.sig"
	smallArtifact      = "small.tar.gz"
	largeArtifact      = "large.tar.gz"
)

// A release as the collector sees it: what its file system lists (every
// asset, each read from GitHub when opened) and the directory holding the
// ones that were downloaded.
func testRelease(t *testing.T) (inner fstest.MapFS, downloaded string) {
	t.Helper()
	statement, err := os.ReadFile(filepath.Join("..", "filesystem", "testdata", "results.intoto.json"))
	require.NoError(t, err)

	remote := []byte("read from GitHub")
	inner = fstest.MapFS{
		keptAttestation:    {Data: remote},
		skippedAttestation: {Data: remote},
		skippedSignature:   {Data: remote},
		smallArtifact:      {Data: []byte("0123456789")},
		largeArtifact:      {Data: []byte(strings.Repeat("x", 100))},
	}
	downloaded = t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(downloaded, keptAttestation), statement, 0o600)) //nolint:gosec // a test directory
	return inner, downloaded
}

func TestBoundedFS(t *testing.T) {
	t.Parallel()
	inner, downloaded := testRelease(t)
	b, err := newBoundedFS(inner, downloaded, cacheExtensions(nil), 50)
	require.NoError(t, err)

	t.Run("names-what-was-not-downloaded", func(t *testing.T) {
		t.Parallel()
		require.Equal(t, []string{skippedAttestation, skippedSignature}, b.skipped)
	})

	t.Run("does-not-list-it", func(t *testing.T) {
		t.Parallel()
		entries, err := fs.ReadDir(b, ".")
		require.NoError(t, err)
		listed := make([]string, 0, len(entries))
		for _, e := range entries {
			listed = append(listed, e.Name())
		}
		require.ElementsMatch(t, []string{keptAttestation, smallArtifact, largeArtifact}, listed)
	})

	t.Run("does-not-read-it-from-github", func(t *testing.T) {
		t.Parallel()
		for _, name := range []string{skippedAttestation, skippedSignature} {
			_, err := b.Open(name)
			require.ErrorIs(t, err, fs.ErrNotExist)
			_, err = fs.Stat(b, name)
			require.ErrorIs(t, err, fs.ErrNotExist)
		}
	})

	t.Run("reads-the-downloaded-copy", func(t *testing.T) {
		t.Parallel()
		data, err := fs.ReadFile(b, keptAttestation)
		require.NoError(t, err)
		require.NotEqual(t, "read from GitHub", string(data))
		require.Contains(t, string(data), "in-toto.io")
	})

	t.Run("reads-an-artifact-up-to-a-size", func(t *testing.T) {
		t.Parallel()
		data, err := fs.ReadFile(b, smallArtifact)
		require.NoError(t, err)
		require.Equal(t, "0123456789", string(data))

		_, err = b.Open(largeArtifact)
		require.ErrorIs(t, err, errArtifactTooLarge)
	})

	t.Run("no-artifact-limit", func(t *testing.T) {
		t.Parallel()
		unbounded, err := newBoundedFS(inner, downloaded, cacheExtensions(nil), 0)
		require.NoError(t, err)
		data, err := fs.ReadFile(unbounded, largeArtifact)
		require.NoError(t, err)
		require.Len(t, data, 100)
	})

	t.Run("a-path-is-not-a-way-out", func(t *testing.T) {
		t.Parallel()
		_, err := b.Open("../" + filepath.Base(downloaded) + "/" + keptAttestation)
		require.Error(t, err)
	})
}

// What the collector downloaded is all it reads once it is gone: a file
// is not fetched again from GitHub.
func TestBoundedFSAfterTheDownloadIsRemoved(t *testing.T) {
	t.Parallel()
	inner, downloaded := testRelease(t)
	b, err := newBoundedFS(inner, downloaded, cacheExtensions(nil), 0)
	require.NoError(t, err)
	require.NoError(t, os.RemoveAll(downloaded))
	_, err = b.Open(keptAttestation)
	require.ErrorIs(t, err, fs.ErrNotExist)
}

// A release with a file over the limits is still fetched: the file is
// skipped and the fetch returns what the others hold. Before, the release's
// file system read it from GitHub when it was opened and the fetch failed
// on its size.
func TestFetchSkipsWhatWasNotDownloaded(t *testing.T) {
	t.Parallel()
	inner, downloaded := testRelease(t)
	b, err := newBoundedFS(inner, downloaded, cacheExtensions(nil), 0)
	require.NoError(t, err)

	driver, err := filesystem.New(
		filesystem.WithFS(b),
		filesystem.WithExtensions(attestationExtensions(nil)),
	)
	require.NoError(t, err)
	atts, err := driver.Fetch(t.Context(), attestation.FetchOptions{MaxReadSize: 4096})
	require.NoError(t, err)
	require.Len(t, atts, 1)

	// The same release read without the bound: the file left out is read
	// from GitHub, and here is not even an attestation.
	open, err := filesystem.New(
		filesystem.WithFS(inner),
		filesystem.WithExtensions(attestationExtensions(nil)),
	)
	require.NoError(t, err)
	atts, err = open.Fetch(t.Context(), attestation.FetchOptions{MaxReadSize: 4096})
	require.NoError(t, err)
	require.Empty(t, atts, "the remote copies are not attestations: only the downloaded one is")
}

func TestToken(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "from-the-environment")
	for _, tc := range []struct {
		name string
		opts Options
		want string
	}{
		{"no token, the environment's is used", Options{}, "from-the-environment"},
		{"no token, and the environment's is refused", Options{NoEnvironmentToken: true}, ""},
		{"a token given is used", Options{Token: "given"}, "given"},
		{"a token given is used, the environment's refused", Options{Token: "given", NoEnvironmentToken: true}, "given"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, (&Collector{Options: tc.opts}).token())
		})
	}
}

func TestLimitOptions(t *testing.T) {
	t.Parallel()
	c := &Collector{Options: defaultOptions}
	require.Equal(t, DefaultMaxAssetSize, c.Options.MaxAssetSize)
	require.Equal(t, DefaultMaxTotalSize, c.Options.MaxTotalSize)
	require.Equal(t, DefaultMaxAssets, c.Options.MaxAssets)
	require.Equal(t, DefaultMaxArtifactSize, c.Options.MaxArtifactSize)

	require.NoError(t, WithMaxAssetSize(1)(c))
	require.NoError(t, WithMaxTotalSize(2)(c))
	require.NoError(t, WithMaxAssets(3)(c))
	require.NoError(t, WithMaxArtifactSize(4)(c))
	require.NoError(t, WithEnvironmentToken(false)(c))
	require.Equal(t, int64(1), c.Options.MaxAssetSize)
	require.Equal(t, int64(2), c.Options.MaxTotalSize)
	require.Equal(t, 3, c.Options.MaxAssets)
	require.Equal(t, int64(4), c.Options.MaxArtifactSize)
	require.True(t, c.Options.NoEnvironmentToken)

	c.Options.RepoURL = "https://github.com/example/repo"
	require.NoError(t, c.Options.Validate())
	c.Options.MaxAssets = -1
	require.Error(t, c.Options.Validate())

	// A collector that never loaded a release closes without complaint.
	require.NoError(t, (&Collector{}).Close())
}
