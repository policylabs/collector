// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"github.com/stretchr/testify/require"

	"github.com/policylabs/collector/envelope/bare"
)

var _ attestation.Fetcher = (*fakeFetcher)(nil)

type fakeFetcher struct {
	fetchFunc                func(context.Context, attestation.FetchOptions) ([]attestation.Envelope, error)
	fetchBySubjectFunc       func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error)
	fetchByPredicateTypeFunc func(context.Context, attestation.FetchOptions, []attestation.PredicateType) ([]attestation.Envelope, error)
}

func (ff *fakeFetcher) Fetch(ctx context.Context, fo attestation.FetchOptions) ([]attestation.Envelope, error) {
	return ff.fetchFunc(ctx, fo)
}

func (ff *fakeFetcher) FetchBySubject(ctx context.Context, fo attestation.FetchOptions, subs []attestation.Subject) ([]attestation.Envelope, error) {
	return ff.fetchBySubjectFunc(ctx, fo, subs)
}

func (ff *fakeFetcher) FetchByPredicateType(ctx context.Context, fo attestation.FetchOptions, pt []attestation.PredicateType) ([]attestation.Envelope, error) {
	return ff.fetchByPredicateTypeFunc(ctx, fo, pt)
}

func TestFetch(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		fn      []func(context.Context, attestation.FetchOptions) ([]attestation.Envelope, error)
		expect  int
		mustErr bool
	}{
		{
			name: "single-repo-single-return",
			fn: []func(context.Context, attestation.FetchOptions) ([]attestation.Envelope, error){
				func(_ context.Context, _ attestation.FetchOptions) ([]attestation.Envelope, error) {
					return []attestation.Envelope{
						&bare.Envelope{},
					}, nil
				},
			},
			expect: 1,
		},
		{
			name: "dual-repo-single-return",
			fn: []func(context.Context, attestation.FetchOptions) ([]attestation.Envelope, error){
				func(_ context.Context, _ attestation.FetchOptions) ([]attestation.Envelope, error) {
					return []attestation.Envelope{
						&bare.Envelope{},
					}, nil
				},
				func(_ context.Context, _ attestation.FetchOptions) ([]attestation.Envelope, error) {
					return []attestation.Envelope{}, nil
				},
			},
			expect: 1,
		},
		{
			name: "single-repo-dual-return",
			fn: []func(context.Context, attestation.FetchOptions) ([]attestation.Envelope, error){
				func(_ context.Context, _ attestation.FetchOptions) ([]attestation.Envelope, error) {
					return []attestation.Envelope{
						&bare.Envelope{}, &bare.Envelope{},
					}, nil
				},
			},
			expect: 2,
		},
		{
			name: "dual-repo-dual-return",
			fn: []func(context.Context, attestation.FetchOptions) ([]attestation.Envelope, error){
				func(_ context.Context, _ attestation.FetchOptions) ([]attestation.Envelope, error) {
					return []attestation.Envelope{
						&bare.Envelope{},
					}, nil
				},
				func(_ context.Context, _ attestation.FetchOptions) ([]attestation.Envelope, error) {
					return []attestation.Envelope{
						&bare.Envelope{},
					}, nil
				},
			},
			expect: 2,
		},
		{
			name: "dual-repo-one-errs",
			fn: []func(context.Context, attestation.FetchOptions) ([]attestation.Envelope, error){
				func(_ context.Context, _ attestation.FetchOptions) ([]attestation.Envelope, error) {
					return []attestation.Envelope{
						&bare.Envelope{},
					}, nil
				},
				func(_ context.Context, _ attestation.FetchOptions) ([]attestation.Envelope, error) {
					return nil, errors.New("synth error")
				},
			},
			mustErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			agent, err := New()
			require.NoError(t, err)
			for _, fn := range tc.fn {
				ff := &fakeFetcher{
					fetchFunc: fn,
				}
				agent.Repositories = append(agent.Repositories, ff)
			}

			res, err := agent.Fetch(t.Context())
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, res)
			require.Len(t, res, tc.expect)
		})
	}
}

func TestFetchAttestationsBySubject(t *testing.T) {
	t.Parallel()

	//nolint:dupl
	for _, tc := range []struct {
		name    string
		fn      []func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error)
		expect  int
		mustErr bool
	}{
		{
			name: "single-repo-single-return",
			fn: []func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error){
				func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error) {
					return []attestation.Envelope{
						&bare.Envelope{},
					}, nil
				},
			},
			expect: 1,
		},
		{
			name: "dual-repo-single-return",
			fn: []func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error){
				func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error) {
					return []attestation.Envelope{
						&bare.Envelope{},
					}, nil
				},
				func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error) {
					return []attestation.Envelope{}, nil
				},
			},
			expect: 1,
		},
		{
			name: "single-repo-dual-return",
			fn: []func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error){
				func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error) {
					return []attestation.Envelope{
						&bare.Envelope{}, &bare.Envelope{},
					}, nil
				},
			},
			expect: 2,
		},
		{
			name: "dual-repo-dual-return",
			fn: []func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error){
				func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error) {
					return []attestation.Envelope{
						&bare.Envelope{},
					}, nil
				},
				func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error) {
					return []attestation.Envelope{
						&bare.Envelope{},
					}, nil
				},
			},
			expect: 2,
		},
		{
			name: "dual-repo-one-errs",
			fn: []func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error){
				func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error) {
					return []attestation.Envelope{
						&bare.Envelope{},
					}, nil
				},
				func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error) {
					return nil, errors.New("synth error")
				},
			},
			mustErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			agent, err := New()
			require.NoError(t, err)
			for _, fn := range tc.fn {
				ff := &fakeFetcher{
					fetchBySubjectFunc: fn,
				}
				agent.Repositories = append(agent.Repositories, ff)
			}

			subs := []attestation.Subject{}

			res, err := agent.FetchAttestationsBySubject(t.Context(), subs)
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, res)
			require.Len(t, res, tc.expect)
		})
	}
}

func TestFetchAttestationsByPredicateType(t *testing.T) {
	t.Parallel()

	//nolint:dupl
	for _, tc := range []struct {
		name    string
		fn      []func(context.Context, attestation.FetchOptions, []attestation.PredicateType) ([]attestation.Envelope, error)
		expect  int
		mustErr bool
	}{
		{
			name: "single-repo-single-return",
			fn: []func(context.Context, attestation.FetchOptions, []attestation.PredicateType) ([]attestation.Envelope, error){
				func(context.Context, attestation.FetchOptions, []attestation.PredicateType) ([]attestation.Envelope, error) {
					return []attestation.Envelope{
						&bare.Envelope{},
					}, nil
				},
			},
			expect: 1,
		},
		{
			name: "dual-repo-single-return",
			fn: []func(context.Context, attestation.FetchOptions, []attestation.PredicateType) ([]attestation.Envelope, error){
				func(context.Context, attestation.FetchOptions, []attestation.PredicateType) ([]attestation.Envelope, error) {
					return []attestation.Envelope{
						&bare.Envelope{},
					}, nil
				},
				func(context.Context, attestation.FetchOptions, []attestation.PredicateType) ([]attestation.Envelope, error) {
					return []attestation.Envelope{}, nil
				},
			},
			expect: 1,
		},
		{
			name: "single-repo-dual-return",
			fn: []func(context.Context, attestation.FetchOptions, []attestation.PredicateType) ([]attestation.Envelope, error){
				func(context.Context, attestation.FetchOptions, []attestation.PredicateType) ([]attestation.Envelope, error) {
					return []attestation.Envelope{
						&bare.Envelope{}, &bare.Envelope{},
					}, nil
				},
			},
			expect: 2,
		},
		{
			name: "dual-repo-dual-return",
			fn: []func(context.Context, attestation.FetchOptions, []attestation.PredicateType) ([]attestation.Envelope, error){
				func(context.Context, attestation.FetchOptions, []attestation.PredicateType) ([]attestation.Envelope, error) {
					return []attestation.Envelope{
						&bare.Envelope{},
					}, nil
				},
				func(context.Context, attestation.FetchOptions, []attestation.PredicateType) ([]attestation.Envelope, error) {
					return []attestation.Envelope{
						&bare.Envelope{},
					}, nil
				},
			},
			expect: 2,
		},
		{
			name: "dual-repo-one-errs",
			fn: []func(context.Context, attestation.FetchOptions, []attestation.PredicateType) ([]attestation.Envelope, error){
				func(context.Context, attestation.FetchOptions, []attestation.PredicateType) ([]attestation.Envelope, error) {
					return []attestation.Envelope{
						&bare.Envelope{},
					}, nil
				},
				func(context.Context, attestation.FetchOptions, []attestation.PredicateType) ([]attestation.Envelope, error) {
					return nil, errors.New("synth error")
				},
			},
			mustErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			agent, err := New()
			require.NoError(t, err)
			for _, fn := range tc.fn {
				ff := &fakeFetcher{
					fetchByPredicateTypeFunc: fn,
				}
				agent.Repositories = append(agent.Repositories, ff)
			}

			res, err := agent.FetchAttestationsByPredicateType(t.Context(), []attestation.PredicateType{"test"})
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, res)
			require.Len(t, res, tc.expect)
		})
	}
}

// fakeStorer records the store calls it gets and fails with err when set.
type fakeStorer struct {
	err   error
	calls int
}

func (f *fakeStorer) Store(_ context.Context, _ attestation.StoreOptions, _ []attestation.Envelope) error {
	f.calls++
	return f.err
}

func TestStoreReachesEveryRepository(t *testing.T) {
	t.Parallel()
	failing := &fakeStorer{err: errors.New("boom")}
	working := &fakeStorer{}

	agent, err := New()
	require.NoError(t, err)
	require.NoError(t, agent.AddRepository(failing, working))

	err = agent.Store(t.Context(), nil)
	require.ErrorContains(t, err, "boom")
	require.Equal(t, 1, failing.calls)
	require.Equal(t, 1, working.calls, "a failing repository must not stop the others")
}

// TestFetchSkipsDriversOnCancelledContext proves the agent does not start a
// driver fetch once the caller's context is done: every fetch entry point
// returns the context error and no driver is called.
func TestFetchSkipsDriversOnCancelledContext(t *testing.T) {
	t.Parallel()

	calls := 0
	record := func() {
		calls++
	}
	fetcher := &fakeFetcher{
		fetchFunc: func(context.Context, attestation.FetchOptions) ([]attestation.Envelope, error) {
			record()
			return nil, nil
		},
		fetchBySubjectFunc: func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error) {
			record()
			return nil, nil
		},
		fetchByPredicateTypeFunc: func(context.Context, attestation.FetchOptions, []attestation.PredicateType) ([]attestation.Envelope, error) {
			record()
			return nil, nil
		},
	}

	agent, err := New()
	require.NoError(t, err)
	require.NoError(t, agent.AddRepository(fetcher))

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err = agent.Fetch(ctx)
	require.ErrorIs(t, err, context.Canceled)

	_, err = agent.FetchAttestationsBySubject(ctx, []attestation.Subject{
		&intoto.ResourceDescriptor{Name: "x", Digest: map[string]string{"sha256": "abc"}},
	})
	require.ErrorIs(t, err, context.Canceled)

	_, err = agent.FetchAttestationsByPredicateType(ctx, []attestation.PredicateType{"https://example.com/p"})
	require.ErrorIs(t, err, context.Canceled)

	require.Equal(t, 0, calls, "no driver may be called once the context is done")
}

// TestStoreStopsOnCancelledContext proves Store checks the context between
// repositories: with a cancelled context no repository is written and the
// context error is returned.
func TestStoreStopsOnCancelledContext(t *testing.T) {
	t.Parallel()

	first := &fakeStorer{}
	second := &fakeStorer{}

	agent, err := New()
	require.NoError(t, err)
	require.NoError(t, agent.AddRepository(first, second))

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	err = agent.Store(ctx, nil)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, 0, first.calls)
	require.Equal(t, 0, second.calls)
}

// TestFetchLimitLargerThanResults proves a limit is the most to return: a
// fetch that finds fewer attestations than its limit returns them all, at
// every fetch entry point, and one that finds more returns the limit.
func TestFetchLimitLargerThanResults(t *testing.T) {
	t.Parallel()

	found := []attestation.Envelope{&bare.Envelope{}, &bare.Envelope{}}
	fetcher := &fakeFetcher{
		fetchFunc: func(context.Context, attestation.FetchOptions) ([]attestation.Envelope, error) {
			return found, nil
		},
		fetchBySubjectFunc: func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error) {
			return found, nil
		},
		fetchByPredicateTypeFunc: func(context.Context, attestation.FetchOptions, []attestation.PredicateType) ([]attestation.Envelope, error) {
			return found, nil
		},
	}
	subjects := []attestation.Subject{
		&intoto.ResourceDescriptor{Name: "x", Digest: map[string]string{"sha256": "abc"}},
	}
	types := []attestation.PredicateType{"https://example.com/p"}

	for _, tc := range []struct {
		name  string
		limit int
		want  int
	}{
		{"larger than what was found", 10, 2},
		{"exactly what was found", 2, 2},
		{"smaller than what was found", 1, 1},
		{"no limit", 0, 2},
		{"negative is no limit", -1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// An agent of its own: the cache is the agent's.
			agent, err := New()
			require.NoError(t, err)
			require.NoError(t, agent.AddRepository(fetcher))

			got, err := agent.Fetch(t.Context(), WithLimit(tc.limit))
			require.NoError(t, err)
			require.Len(t, got, tc.want, "Fetch")

			got, err = agent.FetchAttestationsBySubject(t.Context(), subjects, WithLimit(tc.limit))
			require.NoError(t, err)
			require.Len(t, got, tc.want, "FetchAttestationsBySubject")

			got, err = agent.FetchAttestationsByPredicateType(t.Context(), types, WithLimit(tc.limit))
			require.NoError(t, err)
			require.Len(t, got, tc.want, "FetchAttestationsByPredicateType")
		})
	}
}

// TestAgentsDoNotWaitForEachOther proves a fetch by subject waits only for
// its own agent: while one agent's repository is still answering, another
// agent fetches and returns. The lock was the package's, so in a program
// holding many agents every fetch waited for all the others.
func TestAgentsDoNotWaitForEachOther(t *testing.T) {
	t.Parallel()
	subjects := []attestation.Subject{
		&intoto.ResourceDescriptor{Name: "x", Digest: map[string]string{"sha256": "abc"}},
	}

	started := make(chan struct{})
	release := make(chan struct{})
	slow, err := New(WithRepository(&fakeFetcher{
		fetchBySubjectFunc: func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error) {
			close(started)
			<-release
			return []attestation.Envelope{&bare.Envelope{}}, nil
		},
	}))
	require.NoError(t, err)
	fast, err := New(WithRepository(&fakeFetcher{
		fetchBySubjectFunc: func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error) {
			return []attestation.Envelope{&bare.Envelope{}}, nil
		},
	}))
	require.NoError(t, err)

	slowDone := make(chan error, 1)
	go func() {
		_, err := slow.FetchAttestationsBySubject(t.Context(), subjects)
		slowDone <- err
	}()
	<-started

	fastDone := make(chan error, 1)
	go func() {
		_, err := fast.FetchAttestationsBySubject(t.Context(), subjects)
		fastDone <- err
	}()
	select {
	case err := <-fastDone:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("an agent waited for another agent's fetch")
	}

	close(release)
	require.NoError(t, <-slowDone)
}

// TestAgentFetchesSubjectsOnce proves what the lock is for: fetches for
// the same subjects arriving together ask the repositories once, the rest
// reading what the first one cached. Without a cache none waits.
func TestAgentFetchesSubjectsOnce(t *testing.T) {
	t.Parallel()
	subjects := []attestation.Subject{
		&intoto.ResourceDescriptor{Name: "x", Digest: map[string]string{"sha256": "abc"}},
	}
	const callers = 8

	fetchAll := func(t *testing.T, a *Agent) {
		t.Helper()
		var wg sync.WaitGroup
		errs := make([]error, callers)
		found := make([]int, callers)
		for i := range callers {
			wg.Go(func() {
				atts, err := a.FetchAttestationsBySubject(t.Context(), subjects)
				errs[i], found[i] = err, len(atts)
			})
		}
		wg.Wait()
		for i := range callers {
			require.NoError(t, errs[i])
			require.Equal(t, 1, found[i])
		}
	}

	t.Run("with a cache", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		a, err := New(WithRepository(&fakeFetcher{
			fetchBySubjectFunc: func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error) {
				calls.Add(1)
				time.Sleep(20 * time.Millisecond)
				return []attestation.Envelope{&bare.Envelope{}}, nil
			},
		}))
		require.NoError(t, err)
		fetchAll(t, a)
		require.Equal(t, int32(1), calls.Load())
	})

	t.Run("without a cache", func(t *testing.T) {
		t.Parallel()
		// Every caller is inside the repository at once: none waited.
		// A caller that is kept out gives up, so a lock put back fails
		// the test and does not hang it.
		var inside atomic.Int32
		all := make(chan struct{})
		var together atomic.Bool
		a, err := New(WithRepository(&fakeFetcher{
			fetchBySubjectFunc: func(context.Context, attestation.FetchOptions, []attestation.Subject) ([]attestation.Envelope, error) {
				if inside.Add(1) == callers {
					together.Store(true)
					close(all)
				}
				select {
				case <-all:
				case <-time.After(time.Second):
					// Gave up alone: it no longer counts as inside.
					inside.Add(-1)
				}
				return []attestation.Envelope{&bare.Envelope{}}, nil
			},
		}))
		require.NoError(t, err)
		a.Options.UseCache = false
		a.Options.ParallelFetches = callers
		fetchAll(t, a)
		require.True(t, together.Load(), "the fetches waited for each other")
	})
}
