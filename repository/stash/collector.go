// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

// Package stash implements a collector that reads attestations from a
// Carabiner stash service.
package stash

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	stashclient "github.com/carabiner-dev/stash/pkg/client"
	stashconfig "github.com/carabiner-dev/stash/pkg/client/config"
	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/policylabs/collector/envelope"
	"github.com/policylabs/collector/repository"
)

// TypeMoniker is the string identifying the stash repository type.
const TypeMoniker = "stash"

// Annotations the collector records in the origin of an attestation that
// stash knows the provenance of: one its uploader did not make but found
// somewhere else, and said where (the store's metadata, which is beside
// the attestation and under no signature: it is the uploader's word).
//
// The place itself becomes the origin's URI, so that whoever reads the
// origin of the evidence sees where it was first, not the store it was
// copied to.
const (
	// AnnotationOriginType holds the kind of place the attestation was
	// found at, in the uploader's words: "release", "note", "oci".
	AnnotationOriginType = "github.com/carabiner-dev/stash/origin-type"

	// AnnotationOriginRetrievedAt holds when the attestation was read
	// from there, in RFC 3339.
	AnnotationOriginRetrievedAt = "github.com/carabiner-dev/stash/origin-retrieved-at"
)

// Ensure the collector implements the fetcher interfaces, and stores.
var (
	_ attestation.Storer                           = (*Collector)(nil)
	_ attestation.Fetcher                          = (*Collector)(nil)
	_ attestation.FetcherBySubject                 = (*Collector)(nil)
	_ attestation.FetcherByPredicateType           = (*Collector)(nil)
	_ attestation.FetcherByPredicateTypeAndSubject = (*Collector)(nil)
)

// Build implements the collector factory function. The init string addresses
// the stash tenancy to read from ("stash:<org>[/<namespace>]"); the server
// address and bearer credential come from the stash client environment
// (STASH_URL and STASH_TOKEN / the credentials manager). Programmatic callers
// use New with options instead — the credential is deliberately an option,
// never part of the init string, so configuration files cannot echo it.
var Build = func(istr string) (attestation.Repository, error) {
	return New(WithInit(istr))
}

// Options configures the stash collector.
type Options struct {
	// Org and Namespace address the stash tenancy the collector reads from.
	// Org is required; an empty Namespace reads the default namespace.
	Org       string
	Namespace string

	// URL is the stash service address. When neither URL nor Token is set,
	// both come from the stash client environment.
	URL string

	// Token is the bearer presented to stash.
	Token string

	// Client overrides the constructed stash client (used by tests and by
	// callers that manage their own connection).
	Client stashclient.StashClient
}

type optFn = func(*Options)

// WithInit configures the collector from an init string
// ("stash:<org>[/<namespace>]", moniker optional).
func WithInit(init string) optFn {
	return func(opts *Options) {
		init = strings.TrimPrefix(init, TypeMoniker+":")
		org, namespace, ok := strings.Cut(init, "/")
		opts.Org = org
		if ok {
			opts.Namespace = namespace
		}
	}
}

// WithOrg sets the stash organization to read from.
func WithOrg(org string) optFn {
	return func(opts *Options) { opts.Org = org }
}

// WithNamespace sets the stash namespace to read from ("" = default).
func WithNamespace(namespace string) optFn {
	return func(opts *Options) { opts.Namespace = namespace }
}

// WithURL sets the stash service address.
func WithURL(url string) optFn {
	return func(opts *Options) { opts.URL = url }
}

// WithToken sets the bearer token presented to stash.
func WithToken(token string) optFn {
	return func(opts *Options) { opts.Token = token }
}

// WithClient sets a pre-built stash client, overriding URL/Token.
func WithClient(client stashclient.StashClient) optFn {
	return func(opts *Options) { opts.Client = client }
}

// Collector reads attestations from a stash organization/namespace.
type Collector struct {
	Options Options
	client  stashclient.StashClient
	parsers envelope.ParserList
}

// New returns a new stash collector.
func New(funcs ...optFn) (*Collector, error) {
	opts := Options{}
	for _, fn := range funcs {
		fn(&opts)
	}
	if opts.Org == "" {
		return nil, fmt.Errorf("stash collector: organization is required (init string %q)", TypeMoniker+":<org>[/<namespace>]")
	}

	client := opts.Client
	if client == nil {
		var err error
		client, err = buildClient(&opts)
		if err != nil {
			return nil, fmt.Errorf("building stash client: %w", err)
		}
	}
	return &Collector{
		Options: opts,
		client:  client,
		parsers: envelope.Parsers,
	}, nil
}

// buildClient connects to stash over gRPC (the transport whose filters are
// fully supported server-side). Explicit URL/Token options win; otherwise the
// client environment supplies both.
func buildClient(opts *Options) (stashclient.StashClient, error) {
	if opts.URL == "" && opts.Token == "" {
		return stashclient.NewGRPCClientFromEnv()
	}
	return stashclient.NewGRPCClientFromConfig(&stashconfig.Config{
		BaseURL: opts.URL,
		Token:   opts.Token,
	})
}

// Store implements the attestation.Storer interface: the envelopes are
// uploaded to the configured organization and namespace, each as it
// marshals to JSON.
//
// They go up in one call. Stash answers for each on its own, so one it
// refuses does not stop the rest: the ones that could not be marshaled or
// that stash refused are reported together in a StoreError, by their
// position in envelopes. An attestation stash already holds counts as
// stored: it is there.
func (c *Collector) Store(ctx context.Context, _ attestation.StoreOptions, envelopes []attestation.Envelope) error {
	if len(envelopes) == 0 {
		return nil
	}

	serr := repository.NewStoreError()
	payloads := make([][]byte, 0, len(envelopes))
	positions := make([]int, 0, len(envelopes)) // payload → index in envelopes
	for i, env := range envelopes {
		data, err := json.Marshal(env)
		if err != nil {
			serr.Failed[i] = fmt.Errorf("marshaling envelope: %w", err)
			continue
		}
		payloads = append(payloads, data)
		positions = append(positions, i)
	}
	if len(payloads) == 0 {
		return serr.ErrorOrNil()
	}

	results, err := c.client.UploadAttestations(ctx, c.Options.Org, c.Options.Namespace, payloads)
	if err != nil {
		for _, i := range positions {
			serr.Failed[i] = fmt.Errorf("uploading to stash: %w", err)
		}
		return serr.ErrorOrNil()
	}
	for n, i := range positions {
		switch {
		case n >= len(results) || results[n] == nil:
			serr.Failed[i] = errors.New("stash did not say what became of the attestation")
		case results[n].Error != "":
			serr.Failed[i] = fmt.Errorf("stash refused the attestation: %s", results[n].Error)
		default:
			serr.Stored++
		}
	}
	return serr.ErrorOrNil()
}

// Fetch retrieves attestations from the configured organization/namespace.
func (c *Collector) Fetch(ctx context.Context, opts attestation.FetchOptions) ([]attestation.Envelope, error) {
	return c.query(ctx, opts, []*stashclient.Filters{{}})
}

// FetchBySubject retrieves the attestations matching any of the subjects.
// Stash compares digest filters conjunctively, so a subject carrying several
// digests (e.g. the same commit as both sha1 and gitCommit) is queried one
// digest at a time and the matches are merged. With the equivalence of git
// digests (FetchOptions.GitDigestEquivalence) stash itself also answers
// what states a git object's id the other way; without it, each digest is
// asked for under its algorithm alone.
func (c *Collector) FetchBySubject(ctx context.Context, opts attestation.FetchOptions, subjects []attestation.Subject) ([]attestation.Envelope, error) {
	if len(subjects) == 0 {
		return c.Fetch(ctx, opts)
	}
	return c.query(ctx, opts, subjectFilters("", subjects, opts))
}

// FetchByPredicateType retrieves the attestations carrying any of the
// predicate types.
func (c *Collector) FetchByPredicateType(ctx context.Context, opts attestation.FetchOptions, predicateTypes []attestation.PredicateType) ([]attestation.Envelope, error) {
	if len(predicateTypes) == 0 {
		return c.Fetch(ctx, opts)
	}
	filters := make([]*stashclient.Filters, 0, len(predicateTypes))
	for _, pt := range predicateTypes {
		filters = append(filters, &stashclient.Filters{PredicateType: string(pt)})
	}
	return c.query(ctx, opts, filters)
}

// FetchByPredicateTypeAndSubject retrieves the attestations matching any of
// the subjects while carrying any of the predicate types.
func (c *Collector) FetchByPredicateTypeAndSubject(ctx context.Context, opts attestation.FetchOptions, predicateTypes []attestation.PredicateType, subjects []attestation.Subject) ([]attestation.Envelope, error) {
	switch {
	case len(predicateTypes) == 0:
		return c.FetchBySubject(ctx, opts, subjects)
	case len(subjects) == 0:
		return c.FetchByPredicateType(ctx, opts, predicateTypes)
	}
	var filters []*stashclient.Filters
	for _, pt := range predicateTypes {
		filters = append(filters, subjectFilters(string(pt), subjects, opts)...)
	}
	return c.query(ctx, opts, filters)
}

// subjectFilters expands subjects into single-digest stash filters (plus a
// name/uri filter for subjects that carry no digest), each stamped with the
// given predicate type when non-empty. Subjects with nothing filterable are
// skipped rather than matching everything.
func subjectFilters(predicateType string, subjects []attestation.Subject, opts attestation.FetchOptions) []*stashclient.Filters {
	var out []*stashclient.Filters
	for _, subject := range subjects {
		if subject == nil {
			continue
		}
		digests := subject.GetDigest()
		if len(digests) == 0 {
			if subject.GetName() == "" && subject.GetUri() == "" {
				continue
			}
			out = append(out, &stashclient.Filters{
				PredicateType: predicateType,
				SubjectName:   subject.GetName(),
				SubjectURI:    subject.GetUri(),
			})
			continue
		}
		for algo, value := range digests {
			out = append(out, &stashclient.Filters{
				PredicateType: predicateType,
				SubjectDigest: map[string]string{algo: value},
				// Stash matches a git object's id and the plain hash it
				// is by itself: the digest is sent as asked for, and the
				// equivalence is turned off when the fetch does not want
				// it.
				ExactDigestAlgorithm: !opts.GitDigestEquivalence,
			})
		}
	}
	return out
}

// listPageSize is how many attestations are asked of stash at a time: the
// most it returns in a page, so a listing takes as few round trips as it
// can.
const listPageSize = 1000

// query runs each filter set against stash, merges the matches deduplicated
// by attestation id — the same attestation commonly matches several of the
// expanded filters — and then fetches and parses each raw attestation once.
//
// Every listing is read to its end. Stash may apply a filter to a page
// after reading it, so a page can come back with fewer matches than asked
// for, or none, and still not be the last: only an empty cursor says there
// is nothing more. Stopping at the first page would miss evidence without
// any sign of it.
func (c *Collector) query(ctx context.Context, opts attestation.FetchOptions, filters []*stashclient.Filters) ([]attestation.Envelope, error) {
	seen := map[string]bool{}
	ids := []string{}
	origins := map[string]*stashclient.Origin{}
	for _, filter := range filters {
		if err := c.list(ctx, opts.Limit, filter, seen, &ids, origins); err != nil {
			return nil, err
		}
	}

	envelopes := make([]attestation.Envelope, 0, len(ids))
	for _, id := range ids {
		raw, err := c.client.GetAttestationRaw(ctx, c.Options.Org, c.Options.Namespace, id)
		if err != nil {
			return nil, fmt.Errorf("getting raw attestation %s: %w", id, err)
		}
		envs, err := c.parsers.Parse(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("parsing attestation %s: %w", id, err)
		}
		if opts.KeepContent {
			envelope.KeepContent(envs, raw)
		}
		setOrigin(envs, origins[id])
		envelopes = append(envelopes, envs...)
	}
	if opts.Limit > 0 && len(envelopes) > opts.Limit {
		envelopes = envelopes[:opts.Limit]
	}
	return envelopes, nil
}

// list reads one filter's listing page by page, adding the ids not seen
// before to ids. With a limit it stops once ids holds that many; without
// one it reads until stash says there is no more.
//
// What stash says of where an attestation was found comes with the listing
// and is kept in origins, by id.
func (c *Collector) list(ctx context.Context, limit int, filter *stashclient.Filters, seen map[string]bool, ids *[]string, origins map[string]*stashclient.Origin) error {
	cursor := &stashclient.Cursor{Limit: listPageSize}
	if limit > 0 && limit < listPageSize {
		cursor.Limit = limit
	}
	for {
		if limit > 0 && len(*ids) >= limit {
			return nil
		}
		result, err := c.client.ListAttestations(ctx, c.Options.Org, c.Options.Namespace, filter, cursor)
		if err != nil {
			return fmt.Errorf("listing attestations: %w", err)
		}
		for _, att := range result.Attestations {
			if att == nil || seen[att.ID] {
				continue
			}
			seen[att.ID] = true
			*ids = append(*ids, att.ID)
			if att.Metadata != nil && att.Metadata.Origin != nil {
				origins[att.ID] = att.Metadata.Origin
			}
		}
		// A cursor that does not move would be read forever.
		if result.NextCursor == "" || result.NextCursor == cursor.Token {
			return nil
		}
		cursor = &stashclient.Cursor{Limit: cursor.Limit, Token: result.NextCursor}
	}
}

// setOrigin records where stash says an attestation was found in the
// origin of its envelopes: the place as the origin's URI (and its name,
// when the parser gave none), the kind of place and the time as
// annotations. The digest, and the content when kept, stay what the parser
// read: they are of the bytes, which are the same wherever they were.
//
// An attestation stash knows no origin of is left as the parser read it.
func setOrigin(envs []attestation.Envelope, origin *stashclient.Origin) {
	if origin == nil || (origin.URI == "" && origin.Type == "" && origin.RetrievedAt == nil) {
		return
	}
	for _, env := range envs {
		if env == nil || env.GetPredicate() == nil {
			continue
		}
		rd, ok := env.GetPredicate().GetOrigin().(*intoto.ResourceDescriptor)
		if !ok || rd == nil {
			continue
		}
		if origin.URI != "" {
			rd.Uri = origin.URI
			if rd.GetName() == "" {
				rd.Name = origin.URI
			}
		}
		if origin.Type == "" && origin.RetrievedAt == nil {
			continue
		}
		if rd.GetAnnotations() == nil {
			rd.Annotations = &structpb.Struct{}
		}
		if rd.GetAnnotations().GetFields() == nil {
			rd.Annotations.Fields = map[string]*structpb.Value{}
		}
		if origin.Type != "" {
			rd.Annotations.Fields[AnnotationOriginType] = structpb.NewStringValue(origin.Type)
		}
		if origin.RetrievedAt != nil {
			rd.Annotations.Fields[AnnotationOriginRetrievedAt] = structpb.NewStringValue(
				origin.RetrievedAt.UTC().Format(time.RFC3339),
			)
		}
	}
}
