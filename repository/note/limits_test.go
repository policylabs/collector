// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package note

import (
	"io"
	"strings"
	"testing"

	"github.com/carabiner-dev/vcslocator"
	"github.com/policylabs/attestation"
	"github.com/stretchr/testify/require"
)

// A repository with one commit and an attestation in its notes.
func repoWithNote(t *testing.T) (repoURL, commit string, subjects []attestation.Subject) {
	t.Helper()
	repoPath, commits := initTestRepo(t, 1)
	repoURL = string(vcslocator.NewFromPath(repoPath))
	env := createTestAttestationForCommit(t, commits[0])
	writer, err := New(WithLocator(repoURL+"@"+commits[0]), WithPush(false))
	require.NoError(t, err)
	require.NoError(t, writer.Store(t.Context(), attestation.StoreOptions{}, []attestation.Envelope{env}))
	return repoURL, commits[0], env.GetStatement().GetSubjects()
}

// Reading a commit's notes fetches no more than the collector may: past
// the limit the fetch fails, and is not taken for a commit without notes.
func TestMaxFetchSize(t *testing.T) {
	t.Parallel()
	repoURL, commit, subjects := repoWithNote(t)

	c, err := New(WithLocator(repoURL + "@" + commit))
	require.NoError(t, err)
	require.Equal(t, DefaultMaxFetchSize, c.Options.MaxFetchSize)
	atts, err := c.Fetch(t.Context(), attestation.FetchOptions{})
	require.NoError(t, err)
	require.Len(t, atts, 1)

	small, err := New(WithLocator(repoURL+"@"+commit), WithMaxFetchSize(16))
	require.NoError(t, err)
	_, err = small.Fetch(t.Context(), attestation.FetchOptions{})
	require.ErrorIs(t, err, vcslocator.ErrTooLarge)

	unbounded, err := New(WithLocator(repoURL+"@"+commit), WithMaxFetchSize(0))
	require.NoError(t, err)
	atts, err = unbounded.Fetch(t.Context(), attestation.FetchOptions{})
	require.NoError(t, err)
	require.Len(t, atts, 1)

	// The dynamic collector reads each commit under the same limit.
	dynamic, err := NewDynamic(DynamicRepoURL(repoURL), WithMaxFetchSize(16))
	require.NoError(t, err)
	_, err = dynamic.FetchBySubject(t.Context(), attestation.FetchOptions{}, subjects)
	require.ErrorIs(t, err, vcslocator.ErrTooLarge)

	dynamic, err = NewDynamic(DynamicRepoURL(repoURL))
	require.NoError(t, err)
	atts, err = dynamic.FetchBySubject(t.Context(), attestation.FetchOptions{}, subjects)
	require.NoError(t, err)
	require.Len(t, atts, 1)

	_, err = New(WithMaxFetchSize(-1))
	require.Error(t, err)
}

// Notes larger than a fetch reads are not read in part: cut short, the
// attestations after the cut would be silently missing.
func TestNoteLargerThanReadSize(t *testing.T) {
	t.Parallel()
	repoURL, commit, _ := repoWithNote(t)
	c, err := New(WithLocator(repoURL + "@" + commit))
	require.NoError(t, err)

	_, err = c.Fetch(t.Context(), attestation.FetchOptions{MaxReadSize: 32})
	require.ErrorIs(t, err, ErrNoteTooLarge)

	atts, err := c.Fetch(t.Context(), attestation.FetchOptions{MaxReadSize: 1 << 20})
	require.NoError(t, err)
	require.Len(t, atts, 1)
}

func TestCappedBuffer(t *testing.T) {
	t.Parallel()
	b := &cappedBuffer{max: 8}
	n, err := b.Write([]byte("12345678"))
	require.NoError(t, err)
	require.Equal(t, 8, n)
	require.False(t, b.over)

	_, err = b.Write([]byte("9"))
	require.ErrorIs(t, err, ErrNoteTooLarge)
	require.True(t, b.over)
	require.Equal(t, "12345678", b.buf.String())

	// io.Copy goes through Write: it has no other way in.
	c := &cappedBuffer{max: 4}
	_, err = io.Copy(c, strings.NewReader("12345"))
	require.ErrorIs(t, err, ErrNoteTooLarge)
	require.True(t, c.over)
}

// With the system credentials turned off a repository over ssh is refused
// before anything is dialed, reading and storing, and the refusal is not
// taken for a commit without notes.
func TestSystemCredentialsOff(t *testing.T) {
	t.Parallel()
	const (
		commit = "0123456789abcdef0123456789abcdef01234567"
		sshURL = "git+ssh://git@example.invalid/owner/repo"
	)

	c, err := New(WithLocator(sshURL+"@"+commit), WithSystemCredentials(false))
	require.NoError(t, err)
	require.True(t, c.Options.NoSystemCredentials)
	_, err = c.Fetch(t.Context(), attestation.FetchOptions{})
	require.ErrorIs(t, err, vcslocator.ErrSystemCredentialsOff)

	err = c.Store(t.Context(), attestation.StoreOptions{}, []attestation.Envelope{createTestAttestationForCommit(t, commit)})
	require.ErrorIs(t, err, vcslocator.ErrSystemCredentialsOff)

	dynamic, err := NewDynamic(DynamicRepoURL(sshURL), WithSystemCredentials(false))
	require.NoError(t, err)
	_, err = dynamic.FetchBySubject(
		t.Context(), attestation.FetchOptions{},
		createTestAttestationForCommit(t, commit).GetStatement().GetSubjects(),
	)
	require.ErrorIs(t, err, vcslocator.ErrSystemCredentialsOff)

	// On unless told otherwise.
	on, err := New(WithLocator(sshURL + "@" + commit))
	require.NoError(t, err)
	require.False(t, on.Options.NoSystemCredentials)
}
