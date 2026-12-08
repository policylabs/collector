// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package repository

import (
	"github.com/policylabs/signer"
	"github.com/policylabs/signer/key"
)

// SignatureVerifier is implemented by repositories that support key-based
// signature verification. The agent distributes its keys to any
// repository satisfying this interface when repositories are added.
type SignatureVerifier interface {
	SetKeys(keys []key.PublicKeyProvider)
}

// BundleVerifier is implemented by repositories that verify the sigstore
// bundles they find next to artifacts and can do so with a verifier
// other than the one shared by the whole process: one that trusts the
// certificates of an organization's PKI, for example. The agent hands
// its verifier to any repository satisfying this interface.
type BundleVerifier interface {
	SetVerifier(v *signer.Verifier)
}
