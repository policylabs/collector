// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package filesystem

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"testing"
	"testing/fstest"
	"time"

	"github.com/policylabs/attestation"
	"github.com/policylabs/signer"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/policylabs/signer/key"
	"github.com/policylabs/signer/options"
	sigstore "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

// newPKIRoot returns a self-signed root and the certificate it issued
// to the signer's key.
func newPKIRoot(t *testing.T, signerKey crypto.PublicKey) (root, leaf *x509.Certificate) {
	t.Helper()
	issue := func(tmpl *x509.Certificate, pub crypto.PublicKey, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) *x509.Certificate {
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
		require.NoError(t, err)
		tmpl.SerialNumber = serial
		tmpl.NotBefore = time.Now().Add(-time.Minute)
		tmpl.NotAfter = time.Now().Add(time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, parentKey)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return cert
	}
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootTmpl := &x509.Certificate{
		Subject: pkix.Name{CommonName: "Test Root CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	root = issue(rootTmpl, &rootKey.PublicKey, rootTmpl, rootKey)
	leaf = issue(&x509.Certificate{
		Subject:        pkix.Name{CommonName: "Release signing"},
		EmailAddresses: []string{"release@example.com"},
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}, signerKey, root, rootKey)
	return root, leaf
}

// trustingPKI returns a verifier that trusts the certificate, when
// there is one, and has no sigstore instance, so that it never reaches
// the network.
func trustingPKI(trusted *x509.Certificate) *signer.Verifier {
	return signer.NewVerifier(func(o *options.Verifier) {
		o.SigstoreRootsData = []byte(`{"roots":[]}`)
		if trusted != nil {
			o.TrustedCertificatesPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: trusted.Raw})
		}
	})
}

// The bundle next to an artifact, signed with a key and a certificate of
// an organization's PKI, becomes a signature attestation about the
// artifact when the collector verifies with a verifier that trusts that
// PKI. The signer is the one the certificate names.
func TestFetchPKISignedBundle(t *testing.T) {
	t.Parallel()
	artifact := []byte("This is a test artifact signed under a PKI.\n")
	digest := sha256.Sum256(artifact)

	signingKey, err := key.NewGenerator().GenerateKeyPair()
	require.NoError(t, err)
	public, err := signingKey.PublicKey()
	require.NoError(t, err)
	root, leaf := newPKIRoot(t, public.Key)
	otherRoot, _ := newPKIRoot(t, public.Key)

	// The bundle carries the digest of the artifact, the signature of
	// the key over it and the certificate: what a tool that signs blobs
	// with a key and its certificate writes.
	sig, err := key.NewSigner().SignDigest(signingKey, digest[:])
	require.NoError(t, err)
	bundle, err := protojson.Marshal(&sigstore.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
		VerificationMaterial: &sigstore.VerificationMaterial{
			Content: &sigstore.VerificationMaterial_Certificate{
				Certificate: &protocommon.X509Certificate{RawBytes: leaf.Raw},
			},
		},
		Content: &sigstore.Bundle_MessageSignature{
			MessageSignature: &protocommon.MessageSignature{
				MessageDigest: &protocommon.HashOutput{
					Algorithm: protocommon.HashAlgorithm_SHA2_256, Digest: digest[:],
				},
				Signature: sig,
			},
		},
	})
	require.NoError(t, err)

	fetch := func(t *testing.T, v *signer.Verifier) []attestation.Envelope {
		t.Helper()
		collector, err := New(
			WithFS(fstest.MapFS{
				"artifact.txt":               &fstest.MapFile{Data: artifact},
				"artifact.txt.sigstore.json": &fstest.MapFile{Data: bundle},
			}),
			WithVerifier(v),
		)
		require.NoError(t, err)
		atts, err := collector.Fetch(t.Context(), attestation.FetchOptions{})
		require.NoError(t, err)
		return atts
	}

	t.Run("the pki is trusted", func(t *testing.T) {
		t.Parallel()
		atts := fetch(t, trustingPKI(root))
		require.Len(t, atts, 1)
		require.Equal(t, SignaturePredicateType, atts[0].GetPredicate().GetType())
		require.True(t, atts[0].GetVerification().GetVerified())

		subjects := atts[0].GetStatement().GetSubjects()
		require.Len(t, subjects, 1)
		require.Equal(t, "artifact.txt", subjects[0].GetName())
		require.Equal(t, hex.EncodeToString(digest[:]), subjects[0].GetDigest()["sha256"])

		rootKey, err := key.NewParser().ParsePublicKey(
			pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: root.RawSubjectPublicKeyInfo}),
		)
		require.NoError(t, err)
		principal := "x509::" + rootKey.Fingerprint() + "::email:release@example.com"

		sv, ok := atts[0].GetVerification().(*sapi.Verification)
		require.True(t, ok)
		ids := sv.GetSignature().GetIdentities()
		require.Len(t, ids, 1)
		require.Equal(t, principal, ids[0].Principal())
		require.Nil(t, ids[0].GetSigstore(), "the signer is not a sigstore identity")

		expected, err := sapi.NewIdentityFromPrincipal(principal)
		require.NoError(t, err)
		require.True(t, sv.MatchesIdentity(expected))
	})

	t.Run("another pki is trusted", func(t *testing.T) {
		t.Parallel()
		require.Empty(t, fetch(t, trustingPKI(otherRoot)))
	})

	t.Run("no pki is trusted", func(t *testing.T) {
		t.Parallel()
		require.Empty(t, fetch(t, trustingPKI(nil)))
	})

	t.Run("the verifier can be set later", func(t *testing.T) {
		t.Parallel()
		collector, err := New(WithFS(fstest.MapFS{
			"artifact.txt":               &fstest.MapFile{Data: artifact},
			"artifact.txt.sigstore.json": &fstest.MapFile{Data: bundle},
		}))
		require.NoError(t, err)
		collector.SetVerifier(trustingPKI(root))
		atts, err := collector.Fetch(t.Context(), attestation.FetchOptions{})
		require.NoError(t, err)
		require.Len(t, atts, 1)
	})
}
