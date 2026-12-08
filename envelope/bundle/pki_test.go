// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package bundle

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/policylabs/signer"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/policylabs/signer/key"
	"github.com/policylabs/signer/options"
	"github.com/stretchr/testify/require"
)

const pkiSignerEmail = "release@example.com"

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
		EmailAddresses: []string{pkiSignerEmail},
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}, signerKey, root, rootKey)
	return root, leaf
}

// trustingPKI returns a verifier that trusts the certificate and has no
// sigstore instance, so that it never reaches the network.
func trustingPKI(trusted *x509.Certificate) *signer.Verifier {
	return signer.NewVerifier(func(o *options.Verifier) {
		o.SigstoreRootsData = []byte(`{"roots":[]}`)
		if trusted != nil {
			o.TrustedCertificatesPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: trusted.Raw})
		}
	})
}

// A bundle signed with a key and a certificate of an organization's PKI
// verifies with a verifier that trusts that PKI, and records the signer
// the certificate names. The envelope has no trust of its own: the
// caller hands it the verifier.
func TestVerifyPKISignedBundle(t *testing.T) {
	t.Parallel()
	signingKey, err := key.NewGenerator().GenerateKeyPair()
	require.NoError(t, err)
	public, err := signingKey.PublicKey()
	require.NoError(t, err)
	root, leaf := newPKIRoot(t, public.Key)
	otherRoot, _ := newPKIRoot(t, public.Key)

	artifact, err := signer.NewSigner().SignStatement(
		[]byte(`{
			"_type": "https://in-toto.io/Statement/v1",
			"subject": [{"name": "app", "digest": {"sha256": "5f2b4c1d9e8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c"}}],
			"predicateType": "https://example.com/pki-scan/v1",
			"predicate": {"findings": 0}
		}`),
		options.WithKey(signingKey), options.WithCertificateChain(leaf),
	)
	require.NoError(t, err)
	var data bytes.Buffer
	_, err = artifact.WriteTo(&data)
	require.NoError(t, err)

	// Each case parses the bundle anew: a verification that succeeded
	// stays on the envelope.
	verify := func(t *testing.T, v *signer.Verifier) *sapi.SignatureVerification {
		t.Helper()
		envelopes, err := (&Parser{}).ParseStream(bytes.NewReader(data.Bytes()))
		require.NoError(t, err)
		require.Len(t, envelopes, 1)
		require.NoError(t, envelopes[0].Verify(v))
		sv, ok := envelopes[0].GetVerification().(*sapi.Verification)
		require.True(t, ok)
		return sv.GetSignature()
	}

	t.Run("the pki is trusted", func(t *testing.T) {
		t.Parallel()
		sig := verify(t, trustingPKI(root))
		require.Equal(t, sapi.VerificationStatus_VERIFIED, sig.GetStatus(), sig.GetError())
		require.True(t, sig.GetVerified())

		rootKey, err := key.NewParser().ParsePublicKey(
			pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: root.RawSubjectPublicKeyInfo}),
		)
		require.NoError(t, err)
		require.Len(t, sig.GetIdentities(), 1)
		require.Equal(t,
			"x509::"+rootKey.Fingerprint()+"::email:"+pkiSignerEmail,
			sig.GetIdentities()[0].Principal(),
		)
	})

	t.Run("another pki is trusted", func(t *testing.T) {
		t.Parallel()
		sig := verify(t, trustingPKI(otherRoot))
		require.Equal(t, sapi.VerificationStatus_FAILED, sig.GetStatus())
		require.False(t, sig.GetVerified())
		require.Empty(t, sig.GetIdentities())
	})

	t.Run("no pki is trusted", func(t *testing.T) {
		t.Parallel()
		sig := verify(t, trustingPKI(nil))
		require.False(t, sig.GetVerified())
		require.Empty(t, sig.GetIdentities())
	})
}
