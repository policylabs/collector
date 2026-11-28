// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"testing"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/stretchr/testify/require"

	"github.com/policylabs/collector/repository"
	"github.com/policylabs/collector/repository/coci"
	"github.com/policylabs/collector/repository/git"
	"github.com/policylabs/collector/repository/gitsign"
	"github.com/policylabs/collector/repository/pypi"
)

// The default types register the reassemblers of the repositories that keep
// content only they read back.
func TestDefaultReassemblers(t *testing.T) {
	t.Parallel()
	require.NoError(t, LoadDefaultRepositoryTypes())

	// Each one is reached: content it cannot use fails in the reassembler,
	// not for want of one.
	for _, moniker := range []string{coci.TypeMoniker, git.TypeMoniker, gitsign.TypeMoniker, pypi.TypeMoniker} {
		origin := &intoto.ResourceDescriptor{Content: []byte("not what the repository kept")}
		require.NoError(t, repository.Annotate(origin, moniker, nil))
		_, err := repository.EnvelopesFromOrigin(t.Context(), origin, repository.ReassembleOptions{})
		require.Error(t, err, moniker)
		require.NotErrorIs(t, err, repository.ErrCannotReassemble, moniker)
	}
}
