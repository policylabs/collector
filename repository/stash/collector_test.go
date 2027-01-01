// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package stash

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"

	stashclient "github.com/carabiner-dev/stash/pkg/client"
	ita "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"github.com/stretchr/testify/require"

	"github.com/policylabs/collector/envelope"
	"github.com/policylabs/collector/internal/envtest"
	"github.com/policylabs/collector/repository"
)

const (
	testOrg    = "acme"
	testAtt    = "att-1"
	testCommit = "abc"
)

// fakeStash implements the two StashClient methods the collector uses and
// records the filters of every list call. Attestations are keyed by id; the
// index maps a "algo=value" digest (or "pt=<type>" predicate) filter to the
// ids it matches.
type fakeStash struct {
	stashclient.StashClient

	listed []*stashclient.Filters
	index  map[string][]string
	raw    map[string][]byte
	// metadata is what the store keeps beside an attestation, by id.
	metadata map[string]*stashclient.Metadata

	// pages, for a filter key, serves its listing in these pages instead
	// of all at once: the cursor is the index of the next page. A page may
	// be empty, as stash's are when it filters after reading.
	pages   map[string][][]string
	cursors []*stashclient.Cursor
}

// key renders a filter into the index key used by the fake.
func filterKey(f *stashclient.Filters) string {
	for algo, value := range f.SubjectDigest {
		return algo + "=" + value
	}
	if f.PredicateType != "" {
		return "pt=" + f.PredicateType
	}
	return "all"
}

func (f *fakeStash) ListAttestations(_ context.Context, _, _ string, filters *stashclient.Filters, cursor *stashclient.Cursor) (*stashclient.AttestationList, error) {
	f.listed = append(f.listed, filters)
	f.cursors = append(f.cursors, cursor)
	list := &stashclient.AttestationList{}
	if pages, ok := f.pages[filterKey(filters)]; ok {
		n := 0
		if cursor != nil && cursor.Token != "" {
			var err error
			if n, err = strconv.Atoi(cursor.Token); err != nil || n >= len(pages) {
				return nil, fmt.Errorf("bad cursor %q", cursor.Token)
			}
		}
		for _, id := range pages[n] {
			list.Attestations = append(list.Attestations, &stashclient.Attestation{ID: id, Metadata: f.metadata[id]})
		}
		if n+1 < len(pages) {
			list.NextCursor = strconv.Itoa(n + 1)
		}
		return list, nil
	}
	for _, id := range f.index[filterKey(filters)] {
		list.Attestations = append(list.Attestations, &stashclient.Attestation{ID: id, Metadata: f.metadata[id]})
	}
	return list, nil
}

func (f *fakeStash) GetAttestationRaw(_ context.Context, _, _, id string) ([]byte, error) {
	raw, ok := f.raw[id]
	if !ok {
		return nil, fmt.Errorf("no attestation %q", id)
	}
	return raw, nil
}

// bareStatement returns a minimal in-toto statement the bare parser accepts.
func bareStatement(predicateType string) []byte {
	return []byte(fmt.Sprintf(
		`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"s","digest":{"gitCommit":"abc"}}],"predicateType":%q,"predicate":{}}`,
		predicateType))
}

// digestSubject builds an attestation.Subject carrying the given digests.
func digestSubject(digests map[string]string) attestation.Subject {
	return &ita.ResourceDescriptor{Digest: digests}
}

func TestWithInit(t *testing.T) {
	for init, want := range map[string][2]string{
		"stash:acme":         {testOrg, ""},
		"stash:acme/widgets": {testOrg, "widgets"},
		"acme/widgets":       {testOrg, "widgets"},
	} {
		opts := Options{}
		WithInit(init)(&opts)
		if opts.Org != want[0] || opts.Namespace != want[1] {
			t.Fatalf("WithInit(%q) = %q/%q, want %q/%q", init, opts.Org, opts.Namespace, want[0], want[1])
		}
	}
}

func TestNewRequiresOrg(t *testing.T) {
	if _, err := New(); err == nil {
		t.Fatal("expected an error without an organization")
	}
}

// TestFetchBySubjectFansOutDigests is the core regression test: stash
// compares digest filters conjunctively, so a subject with two digests must
// become two single-digest queries, and an attestation matching both must be
// fetched exactly once.
func TestFetchBySubjectFansOutDigests(t *testing.T) {
	fake := &fakeStash{
		index: map[string][]string{
			"sha1=" + testCommit:      {testAtt},
			"gitCommit=" + testCommit: {testAtt, "att-2"},
		},
		raw: map[string][]byte{
			testAtt: bareStatement("https://example.com/one"),
			"att-2": bareStatement("https://example.com/two"),
		},
	}
	c, err := New(WithOrg(testOrg), WithClient(fake))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	envs, err := c.FetchBySubject(context.Background(), attestation.FetchOptions{},
		[]attestation.Subject{digestSubject(map[string]string{"sha1": testCommit, "gitCommit": testCommit})})
	if err != nil {
		t.Fatalf("FetchBySubject: %v", err)
	}
	if len(fake.listed) != 2 {
		t.Fatalf("issued %d list calls, want 2 (one per digest)", len(fake.listed))
	}
	for _, f := range fake.listed {
		if len(f.SubjectDigest) != 1 {
			t.Fatalf("a query carried %d digests, want exactly 1 (stash ANDs them)", len(f.SubjectDigest))
		}
	}
	// att-1 matched both queries but must be fetched/parsed once.
	if len(envs) != 2 {
		t.Fatalf("fetched %d envelopes, want 2 (deduplicated)", len(envs))
	}
}

func TestFetchByPredicateTypeAndSubject(t *testing.T) {
	fake := &fakeStash{
		index: map[string][]string{
			"gitCommit=" + testCommit: {testAtt},
		},
		raw: map[string][]byte{
			testAtt: bareStatement("https://example.com/one"),
		},
	}
	c, err := New(WithOrg(testOrg), WithNamespace("widgets"), WithClient(fake))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	envs, err := c.FetchByPredicateTypeAndSubject(context.Background(), attestation.FetchOptions{},
		[]attestation.PredicateType{"https://example.com/one"},
		[]attestation.Subject{digestSubject(map[string]string{"gitCommit": testCommit})})
	if err != nil {
		t.Fatalf("FetchByPredicateTypeAndSubject: %v", err)
	}
	if len(fake.listed) != 1 {
		t.Fatalf("issued %d list calls, want 1", len(fake.listed))
	}
	if got := fake.listed[0].PredicateType; got != "https://example.com/one" {
		t.Fatalf("query predicate type = %q", got)
	}
	if len(envs) != 1 {
		t.Fatalf("fetched %d envelopes, want 1", len(envs))
	}
}

func TestSubjectFiltersSkipsEmptySubjects(t *testing.T) {
	filters := subjectFilters("", []attestation.Subject{
		digestSubject(nil), // nothing filterable: must not match everything
		&ita.ResourceDescriptor{Name: "named"},
	}, attestation.FetchOptions{})
	if len(filters) != 1 {
		t.Fatalf("built %d filters, want 1 (the named subject)", len(filters))
	}
	if filters[0].SubjectName != "named" {
		t.Fatalf("filter subject name = %q", filters[0].SubjectName)
	}
}

// A digest reaches stash as it was asked for, one filter each, and the
// fetch says if stash matches a git object's id and the plain hash it is.
func TestSubjectFiltersGitDigestEquivalence(t *testing.T) {
	subjects := []attestation.Subject{digestSubject(map[string]string{"gitCommit": testCommit})}

	for name, tc := range map[string]struct {
		opts  attestation.FetchOptions
		exact bool
	}{
		"equivalent":          {attestation.FetchOptions{GitDigestEquivalence: true}, false},
		"the algorithm alone": {attestation.FetchOptions{}, true},
	} {
		filters := subjectFilters("", subjects, tc.opts)
		if len(filters) != 1 {
			t.Fatalf("%s: built %d filters, want 1: nothing is added to the subject", name, len(filters))
		}
		if got := filters[0].SubjectDigest; len(got) != 1 || got["gitCommit"] != testCommit {
			t.Errorf("%s: digest = %v, want the commit as asked for", name, got)
		}
		if filters[0].ExactDigestAlgorithm != tc.exact {
			t.Errorf("%s: exact algorithm = %v, want %v", name, filters[0].ExactDigestAlgorithm, tc.exact)
		}
	}
}

// A listing is read to its last page, through pages that hold no match:
// stash filters by subject after reading a page, so only an empty cursor
// ends a listing.
func TestFetchReadsEveryPage(t *testing.T) {
	fake := &fakeStash{
		pages: map[string][][]string{
			"gitCommit=" + testCommit: {{testAtt}, {}, {"att-2", testAtt}, {"att-3"}},
		},
		raw: map[string][]byte{
			testAtt: bareStatement("https://example.com/one"),
			"att-2": bareStatement("https://example.com/two"),
			"att-3": bareStatement("https://example.com/three"),
		},
	}
	c, err := New(WithOrg(testOrg), WithClient(fake))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	subjects := []attestation.Subject{digestSubject(map[string]string{"gitCommit": testCommit})}

	envs, err := c.FetchBySubject(context.Background(), attestation.FetchOptions{}, subjects)
	if err != nil {
		t.Fatalf("FetchBySubject: %v", err)
	}
	if len(envs) != 3 {
		t.Fatalf("fetched %d envelopes, want the 3 across every page", len(envs))
	}
	if len(fake.listed) != 4 {
		t.Fatalf("issued %d list calls, want 4 (one per page)", len(fake.listed))
	}
	for i, cursor := range fake.cursors {
		if cursor == nil || cursor.Limit != listPageSize {
			t.Errorf("call %d asked for %+v, want pages of %d", i, cursor, listPageSize)
		}
	}

	// A limit stops the reading once it is met, and caps what is returned.
	fake.listed, fake.cursors = nil, nil
	envs, err = c.FetchBySubject(context.Background(), attestation.FetchOptions{Limit: 2}, subjects)
	if err != nil {
		t.Fatalf("FetchBySubject (limit): %v", err)
	}
	if len(envs) != 2 {
		t.Fatalf("fetched %d envelopes, want 2 (the limit)", len(envs))
	}
	if len(fake.listed) != 3 {
		t.Fatalf("issued %d list calls, want 3: it stops at the page that meets the limit", len(fake.listed))
	}
	if fake.cursors[0].Limit != 2 {
		t.Errorf("asked for pages of %d, want the limit", fake.cursors[0].Limit)
	}
}

// loopingStash answers every listing with the cursor it was given, as a
// store that never ends its listing would.
type loopingStash struct {
	stashclient.StashClient
	calls int
}

func (l *loopingStash) ListAttestations(_ context.Context, _, _ string, _ *stashclient.Filters, cursor *stashclient.Cursor) (*stashclient.AttestationList, error) {
	l.calls++
	next := "again"
	if cursor != nil && cursor.Token != "" {
		next = cursor.Token
	}
	return &stashclient.AttestationList{NextCursor: next}, nil
}

// A cursor that does not move ends the listing instead of reading forever.
func TestFetchStopsOnACursorThatDoesNotMove(t *testing.T) {
	looping := &loopingStash{}
	c, err := New(WithOrg(testOrg), WithClient(looping))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	envs, err := c.Fetch(context.Background(), attestation.FetchOptions{})
	if err != nil || len(envs) != 0 {
		t.Fatalf("Fetch = %d envelopes, %v", len(envs), err)
	}
	if looping.calls != 2 {
		t.Errorf("listed %d times, want 2", looping.calls)
	}
}

// What stash says of where an attestation was found reaches the origin of
// its envelope: the place as its URI, the kind of place and the time as
// annotations. The digest stays that of the bytes, and an attestation
// stash knows no origin of is left as the parser read it.
func TestFetchSetsTheOriginStashKnows(t *testing.T) {
	t.Parallel()
	const place = "https://github.com/example/repo/releases/download/v1.0.0/sbom.intoto.json"
	when := time.Date(2026, 12, 17, 10, 30, 0, 0, time.FixedZone("", -6*3600))

	fake := &fakeStash{
		index: map[string][]string{"all": {"mirrored", "made", "half", "empty"}},
		raw: map[string][]byte{
			"mirrored": bareStatement("https://example.com/a"),
			"made":     bareStatement("https://example.com/b"),
			"half":     bareStatement("https://example.com/c"),
			"empty":    bareStatement("https://example.com/d"),
		},
		metadata: map[string]*stashclient.Metadata{
			"mirrored": {Origin: &stashclient.Origin{Type: "release", URI: place, RetrievedAt: &when}},
			// Annotations of the uploader's, and no origin.
			"made":  {Annotations: map[string]string{"event": "push"}},
			"half":  {Origin: &stashclient.Origin{Type: "note"}},
			"empty": {Origin: &stashclient.Origin{}},
		},
	}
	c, err := New(WithOrg(testOrg), WithClient(fake))
	require.NoError(t, err)

	origin := func(t *testing.T, env attestation.Envelope) *ita.ResourceDescriptor {
		t.Helper()
		rd, ok := env.GetPredicate().GetOrigin().(*ita.ResourceDescriptor)
		require.True(t, ok)
		return rd
	}

	for _, keep := range []bool{false, true} {
		envs, err := c.Fetch(t.Context(), attestation.FetchOptions{KeepContent: keep})
		require.NoError(t, err)
		require.Len(t, envs, 4)

		mirrored := origin(t, envs[0])
		require.Equal(t, place, mirrored.GetUri())
		require.Equal(t, place, mirrored.GetName())
		fields := mirrored.GetAnnotations().GetFields()
		require.Equal(t, "release", fields[AnnotationOriginType].GetStringValue())
		require.Equal(t, "2026-12-17T16:30:00Z", fields[AnnotationOriginRetrievedAt].GetStringValue())
		sum := sha256.Sum256(fake.raw["mirrored"])
		require.Equal(t, hex.EncodeToString(sum[:]), mirrored.GetDigest()["sha256"])
		require.Equal(t, keep, len(mirrored.GetContent()) > 0)

		for _, i := range []int{1, 3} {
			untouched := origin(t, envs[i])
			require.Empty(t, untouched.GetUri())
			require.Empty(t, untouched.GetName())
			require.Nil(t, untouched.GetAnnotations())
		}

		half := origin(t, envs[2])
		require.Empty(t, half.GetUri())
		require.Equal(t, "note", half.GetAnnotations().GetFields()[AnnotationOriginType].GetStringValue())
		require.NotContains(t, half.GetAnnotations().GetFields(), AnnotationOriginRetrievedAt)
	}
}

// uploadingStash records what is uploaded and answers as scripted: results
// by position, or an error for the whole call.
type uploadingStash struct {
	stashclient.StashClient

	org, namespace string
	uploaded       [][]byte
	results        []*stashclient.UploadResult
	err            error
}

func (u *uploadingStash) UploadAttestations(_ context.Context, org, namespace string, attestations [][]byte) ([]*stashclient.UploadResult, error) {
	u.org, u.namespace = org, namespace
	u.uploaded = attestations
	if u.err != nil {
		return nil, u.err
	}
	if u.results != nil {
		return u.results, nil
	}
	out := make([]*stashclient.UploadResult, len(attestations))
	for i := range attestations {
		out[i] = &stashclient.UploadResult{AttestationID: "att-" + strconv.Itoa(i)}
	}
	return out, nil
}

// storable parses n bare statements into envelopes the collector can
// marshal back.
func storable(t *testing.T, n int) []attestation.Envelope {
	t.Helper()
	var out []attestation.Envelope
	for i := range n {
		envs, err := envelope.Parsers.Parse(bytes.NewReader(bareStatement("https://example.com/predicate/v" + strconv.Itoa(i))))
		require.NoError(t, err)
		out = append(out, envs...)
	}
	require.Len(t, out, n)
	return out
}

func TestStoreUploadsToTheNamespace(t *testing.T) {
	t.Parallel()
	fake := &uploadingStash{}
	c, err := New(WithOrg(testOrg), WithNamespace("project:widgets"), WithClient(fake))
	require.NoError(t, err)

	envs := storable(t, 2)
	require.NoError(t, c.Store(t.Context(), attestation.StoreOptions{}, envs))
	require.Equal(t, testOrg, fake.org)
	require.Equal(t, "project:widgets", fake.namespace)
	require.Len(t, fake.uploaded, 2)
	for i, data := range fake.uploaded {
		want, err := json.Marshal(envs[i])
		require.NoError(t, err)
		require.JSONEq(t, string(want), string(data))
	}

	// Nothing to store is nothing to upload.
	fake.uploaded = nil
	require.NoError(t, c.Store(t.Context(), attestation.StoreOptions{}, nil))
	require.Nil(t, fake.uploaded)
}

// One envelope that cannot be marshaled, and one stash refuses, do not stop
// the others: the error says which failed, by their position.
func TestStoreSkipsFailingEnvelopes(t *testing.T) {
	t.Parallel()
	fake := &uploadingStash{results: []*stashclient.UploadResult{
		{AttestationID: "a"},
		{Error: "namespace is read-only"},
		{AttestationID: "c", Existed: true},
	}}
	c, err := New(WithOrg(testOrg), WithClient(fake))
	require.NoError(t, err)

	good := storable(t, 3)
	envs := []attestation.Envelope{good[0], envtest.Unserializable{}, good[1], good[2]}
	err = c.Store(t.Context(), attestation.StoreOptions{}, envs)
	var serr *repository.StoreError
	require.ErrorAs(t, err, &serr)
	// The first and the one stash already held are stored.
	require.Equal(t, 2, serr.Stored)
	require.Len(t, serr.Failed, 2)
	require.ErrorIs(t, serr.Failed[1], envtest.ErrUnserializable)
	require.ErrorContains(t, serr.Failed[2], "namespace is read-only")
	require.Len(t, fake.uploaded, 3)
}

func TestStoreReportsAFailedUpload(t *testing.T) {
	t.Parallel()
	c, err := New(WithOrg(testOrg), WithClient(&uploadingStash{err: errors.New("permission denied")}))
	require.NoError(t, err)

	err = c.Store(t.Context(), attestation.StoreOptions{}, storable(t, 2))
	var serr *repository.StoreError
	require.ErrorAs(t, err, &serr)
	require.True(t, serr.AllFailed())
	require.Len(t, serr.Failed, 2)
	require.ErrorContains(t, serr.Failed[0], "permission denied")

	// Fewer answers than attestations: the ones not answered for failed.
	short := &uploadingStash{results: []*stashclient.UploadResult{{AttestationID: "a"}}}
	c, err = New(WithOrg(testOrg), WithClient(short))
	require.NoError(t, err)
	err = c.Store(t.Context(), attestation.StoreOptions{}, storable(t, 2))
	require.ErrorAs(t, err, &serr)
	require.Equal(t, 1, serr.Stored)
	require.Contains(t, serr.Failed, 1)
}
