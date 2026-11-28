// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package repository

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"github.com/policylabs/signer/key"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/policylabs/collector/envelope"
)

// Annotations a repository records in the origin of an attestation when the
// content it keeps there is not the attestation itself but what it was built
// from. An envelope parser cannot read such content back: the repository
// that kept it has to build the attestation again.
const (
	// AnnotationRepository names the repository type, by its moniker, that
	// reassembles the attestation from the content of the origin.
	AnnotationRepository = "github.com/policylabs/collector/repository"

	// AnnotationMaterial holds what the repository needs to reassemble the
	// attestation that is not in the content. Its shape is private to each
	// repository type.
	AnnotationMaterial = "github.com/policylabs/collector/material"
)

// ReassembleOptions is what a reassembler takes besides the origin: what a
// repository would have been configured with when it first read the
// attestation, and that an origin does not record.
type ReassembleOptions struct {
	// Keys are the public keys to verify signatures with, for the
	// attestations whose verification is established when they are built
	// (the signature of a git object, a cosign signature made with a key).
	// Without them such an attestation comes back unverified, or cannot be
	// rebuilt at all.
	Keys []key.PublicKeyProvider
}

// Reassembler rebuilds the attestations a repository type made out of the
// content kept in an origin, from that content and the material recorded
// with it. It gives back what the repository returned when it first read
// them.
type Reassembler func(ctx context.Context, origin *intoto.ResourceDescriptor, opts ReassembleOptions) ([]attestation.Envelope, error)

var (
	reassemblers   = map[string]Reassembler{}
	reassemblersMu sync.RWMutex

	// ErrReassemblerRegistered is returned when registering a reassembler
	// for a repository type that already has one.
	ErrReassemblerRegistered = errors.New("reassembler already registered for the repository type")

	// ErrNoContent is returned when an origin keeps no content to read.
	ErrNoContent = errors.New("origin keeps no content")

	// ErrCannotReassemble is returned when the content of an origin is not
	// an attestation and nothing is registered to rebuild one from it.
	ErrCannotReassemble = errors.New("content is not an attestation and cannot be reassembled into one")
)

// RegisterReassembler registers the function that rebuilds the attestations
// of a repository type from the content it keeps in their origin. A moniker
// that already has one keeps it, and the call answers
// ErrReassemblerRegistered.
//
// The registry lives here, apart from the one of the repository types in
// the collector package, so that reading kept content back does not take
// importing every repository type: a program registers the reassemblers of
// the types it wants, or all of them with collector.LoadDefaultRepositoryTypes.
func RegisterReassembler(moniker string, fn Reassembler) error {
	reassemblersMu.Lock()
	defer reassemblersMu.Unlock()
	if _, ok := reassemblers[moniker]; ok {
		return ErrReassemblerRegistered
	}
	reassemblers[moniker] = fn
	return nil
}

// UnregisterReassembler removes the reassembler of a repository type.
func UnregisterReassembler(moniker string) {
	reassemblersMu.Lock()
	delete(reassemblers, moniker)
	reassemblersMu.Unlock()
}

// EnvelopesFromOrigin reads back the attestations kept in an origin, as a
// repository returned them when it was asked to keep their content (see the
// KeepContent fetch option). They come back as read, with the origin they
// were read from as their own, and are verified as any attestation is.
//
// Content of a media type an envelope parser reads is the attestation
// itself and is parsed. Any other content is what an attestation was built
// from: the origin names the repository type that kept it, and the
// reassembler registered for that type builds the attestation again. The
// options carry what the repository was configured with and the origin does
// not record, such as the keys to verify signatures with; parsed content
// does not use them.
func EnvelopesFromOrigin(ctx context.Context, origin *intoto.ResourceDescriptor, opts ReassembleOptions) ([]attestation.Envelope, error) {
	if len(origin.GetContent()) == 0 {
		return nil, ErrNoContent
	}

	var envs []attestation.Envelope
	if parser := envelope.Parsers.ForMediaType(origin.GetMediaType()); parser != nil {
		var err error
		envs, err = parser.ParseStream(bytes.NewReader(origin.GetContent()))
		if err != nil {
			return nil, fmt.Errorf("parsing content of type %q: %w", origin.GetMediaType(), err)
		}
	} else {
		moniker := Annotated(origin)
		if moniker == "" {
			return nil, fmt.Errorf("%w: the origin names no repository type", ErrCannotReassemble)
		}
		reassemblersMu.RLock()
		reassemble, ok := reassemblers[moniker]
		reassemblersMu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("%w: no reassembler for repository type %q", ErrCannotReassemble, moniker)
		}
		var err error
		envs, err = reassemble(ctx, origin, opts)
		if err != nil {
			return nil, fmt.Errorf("reassembling with repository type %q: %w", moniker, err)
		}
	}

	// The parsers record an origin of their own, the digest of what they
	// read. Give the attestations the one they were read from, which also
	// says where they came from and keeps their content.
	for _, env := range envs {
		if env != nil && env.GetPredicate() != nil {
			env.GetPredicate().SetOrigin(origin)
		}
	}
	return envs, nil
}

// Annotate records in an origin the repository type that reassembles its
// content and the material it needs to do it. Other annotations are kept.
func Annotate(origin *intoto.ResourceDescriptor, moniker string, material map[string]any) error {
	if origin == nil {
		return errors.New("no origin to annotate")
	}
	if moniker == "" {
		return errors.New("no repository type to annotate the origin with")
	}
	m, err := structpb.NewStruct(material)
	if err != nil {
		return fmt.Errorf("encoding reassembly material: %w", err)
	}
	if origin.GetAnnotations() == nil {
		origin.Annotations = &structpb.Struct{}
	}
	if origin.GetAnnotations().GetFields() == nil {
		origin.Annotations.Fields = map[string]*structpb.Value{}
	}
	origin.Annotations.Fields[AnnotationRepository] = structpb.NewStringValue(moniker)
	origin.Annotations.Fields[AnnotationMaterial] = structpb.NewStructValue(m)
	return nil
}

// Annotated returns the repository type an origin names to reassemble its
// content, empty when it names none.
func Annotated(origin *intoto.ResourceDescriptor) string {
	return origin.GetAnnotations().GetFields()[AnnotationRepository].GetStringValue()
}

// Material returns the reassembly material recorded in an origin as plain
// values, nil when there is none.
func Material(origin *intoto.ResourceDescriptor) map[string]any {
	m := origin.GetAnnotations().GetFields()[AnnotationMaterial].GetStructValue()
	if m == nil {
		return nil
	}
	return m.AsMap()
}
