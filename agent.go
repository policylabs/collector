// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/nozzle/throttler"
	"github.com/policylabs/attestation"
	"github.com/policylabs/signer"
	"github.com/policylabs/signer/key"
	"github.com/sirupsen/logrus"

	"github.com/policylabs/collector/envelope"
	"github.com/policylabs/collector/filters"
	"github.com/policylabs/collector/repository"
)

var (
	ErrNoFetcherConfigured = errors.New("no repository with fetch capabilities configured")
	ErrNoStorerConfigured  = errors.New("no repository with store capabilities configured")
)

// New returns a new agent with the default options
func New(funcs ...InitFunction) (*Agent, error) {
	agent := NewWithOptions(&defaultOptions)
	for _, fn := range funcs {
		if err := fn(agent); err != nil {
			return nil, err
		}
	}
	agent.equip(agent.Repositories...)
	return agent, nil
}

// NewWithOptions returns a new agent configured with a specific options set
func NewWithOptions(opts *Options) *Agent {
	return &Agent{
		Options:      *opts,
		Cache:        NewMemoryCache(),
		Repositories: []attestation.Repository{},
	}
}

// Agent is the attestations collector agent. The agent registers a number
// of repositories and can look for attestations in them.
//
// The agent exposes the attestation.Fetcher and attestation.Storer methods,
// when called, the collector agent invokes the corresponding method in all
// configured repository drivers.
type Agent struct {
	Options      Options
	Cache        Cache
	Repositories []attestation.Repository

	// fetchMu makes one fetch by subject at a time fill the agent's
	// cache: a second one for the same subjects waits and reads what the
	// first found, and does not ask the repositories again. It is the
	// agent's own: what another agent fetches is not waited for.
	fetchMu sync.Mutex
}

// distributeKeysTo sends the agent's verification keys to the given
// repositories if they implement the repository.SignatureVerifier interface.
func (agent *Agent) distributeKeysTo(repos ...attestation.Repository) {
	if len(agent.Options.Keys) == 0 {
		return
	}
	for _, r := range repos {
		if sv, ok := r.(repository.SignatureVerifier); ok {
			sv.SetKeys(agent.Options.Keys)
		}
	}
}

// distributeVerifierTo hands the agent's verifier to the given
// repositories if they implement the repository.BundleVerifier interface.
func (agent *Agent) distributeVerifierTo(repos ...attestation.Repository) {
	if agent.Options.Verifier == nil {
		return
	}
	for _, r := range repos {
		if bv, ok := r.(repository.BundleVerifier); ok {
			bv.SetVerifier(agent.Options.Verifier)
		}
	}
}

// equip hands the repositories what the agent holds to verify
// signatures with: its keys and its verifier.
func (agent *Agent) equip(repos ...attestation.Repository) {
	agent.distributeKeysTo(repos...)
	agent.distributeVerifierTo(repos...)
}

func (agent *Agent) AddRepositoryFromString(init string) error {
	repo, err := RepositoryFromString(init)
	if err != nil {
		return fmt.Errorf("building repo: %w", err)
	}
	agent.Repositories = append(agent.Repositories, repo)
	agent.equip(repo)
	return nil
}

// SetVerifier sets the verifier of the agent and hands it to all
// currently registered repositories that verify bundles. See
// WithVerifier.
func (agent *Agent) SetVerifier(v *signer.Verifier) {
	agent.Options.Verifier = v
	agent.distributeVerifierTo(agent.Repositories...)
}

// AddKeys appends verification keys to the agent and distributes them
// to all currently registered repositories that support signature verification.
func (agent *Agent) AddKeys(keys ...key.PublicKeyProvider) {
	agent.Options.Keys = append(agent.Options.Keys, keys...)
	agent.distributeKeysTo(agent.Repositories...)
}

// AddRepsitory adds a new repository to collect attestations
func (agent *Agent) AddRepository(repos ...attestation.Repository) error {
	agent.Repositories = append(agent.Repositories, repos...)
	agent.equip(repos...)
	return nil
}

// Fetch is a general attestation fetcher. It is intended to return attestations
// in the preferred order of the driver without any optimization whatsoever.
func (agent *Agent) Fetch(ctx context.Context, optFn ...FetchOptionsFunc) ([]attestation.Envelope, error) {
	mutex := sync.Mutex{}
	ret := []attestation.Envelope{}

	// Filter the repos to get the fetchers
	repos := agent.fetcherRepos()
	if len(repos) == 0 {
		return nil, ErrNoFetcherConfigured
	}

	opts := agent.Options.Fetch
	opts.MaxReadSize = agent.Options.MaxReadSize
	if len(optFn) > 0 {
		for _, o := range optFn {
			o(&opts)
		}
	}

	t := throttler.New(agent.Options.ParallelFetches, len(repos))

	for _, r := range repos {
		go func(r attestation.Fetcher) {
			// Do not start a fetch the caller has already given up on
			if err := ctx.Err(); err != nil {
				t.Done(err)
				return
			}

			// Call the repo driver's fetch method
			atts, err := r.Fetch(ctx, opts)
			if err != nil {
				t.Done(err)
				return
			}

			mutex.Lock()
			ret = append(ret, atts...)
			mutex.Unlock()
			t.Done(nil)
		}(r)
		t.Throttle()
	}

	if opts.Query != nil {
		ret = opts.Query.Run(ret)
	}

	ret = limit(ret, opts.Limit)

	return ret, errors.Join(t.Errs()...)
}

// FetchAttestationsBySubject requests all attestations about a list of subjects
// from the configured repositories. It is understood that the repos will return
// all attestations available about the specified subjects.
func (agent *Agent) FetchAttestationsBySubject(ctx context.Context, subjects []attestation.Subject, optFn ...FetchOptionsFunc) ([]attestation.Envelope, error) {
	// Lock the entire fetch operation to prevent cache races
	mutex := sync.Mutex{}
	ret := []attestation.Envelope{}

	// Filter the repos to get the fetchers
	repos := agent.fetcherRepos()
	if len(repos) == 0 {
		if agent.Options.FailIfNoFetchers {
			return nil, ErrNoFetcherConfigured
		}
		logrus.Debugf("WARN: No fetcher repos configured")
		return ret, nil
	}

	opts := agent.Options.Fetch
	opts.MaxReadSize = agent.Options.MaxReadSize
	for _, f := range optFn {
		f(&opts)
	}

	// Query the cache to see if we have cached attestations
	if agent.Options.UseCache && agent.Cache != nil {
		cachedAtts, err := agent.Cache.GetAttestationsBySubject(ctx, subjects)
		if err != nil {
			return nil, fmt.Errorf("querying attestations cache: %w", err)
		}

		if cachedAtts != nil {
			ret = *cachedAtts
		}
	}

	// If the cache returned data, skip fetching
	if len(ret) == 0 {
		// The lock is there for the cache: with none there is nothing a
		// second fetch could reuse, and no reason for it to wait.
		if agent.Options.UseCache && agent.Cache != nil {
			agent.fetchMu.Lock()
			defer agent.fetchMu.Unlock()
		}

		// Re-check cache after acquiring the lock — another goroutine may
		// have populated it while we were waiting.
		if agent.Options.UseCache && agent.Cache != nil {
			cachedAtts, err := agent.Cache.GetAttestationsBySubject(ctx, subjects)
			if err != nil {
				return nil, fmt.Errorf("querying attestations cache: %w", err)
			}
			if cachedAtts != nil {
				ret = *cachedAtts
			}
		}

		// Only fetch from repositories if cache re-check still empty.
		if len(ret) == 0 {
			m := []map[string]string{}
			for _, s := range subjects {
				m = append(m, s.GetDigest())
			}

			q := attestation.NewQuery().WithFilter(&filters.SubjectHashMatcher{
				HashSets: m,
			})

			t := throttler.New(agent.Options.ParallelFetches, len(repos))

			for _, r := range repos {
				go func(r attestation.Fetcher) {
					// Do not start a fetch the caller has already given up on
					if err := ctx.Err(); err != nil {
						t.Done(err)
						return
					}

					var err error
					var atts []attestation.Envelope
					if fr, ok := r.(attestation.FetcherBySubject); ok {
						atts, err = fr.FetchBySubject(ctx, opts, subjects)
					} else {
						atts, err = r.Fetch(ctx, opts)
						if err == nil {
							atts = q.Run(atts)
						}
					}
					if err != nil {
						t.Done(err)
						return
					}

					mutex.Lock()
					ret = append(ret, atts...)
					mutex.Unlock()
					t.Done(nil)
				}(r)
				t.Throttle()
			}
			if err := errors.Join(t.Errs()...); err != nil {
				return nil, fmt.Errorf("fetch throttler error: %w", err)
			}
			if agent.Options.UseCache && agent.Cache != nil {
				err := agent.Cache.StoreAttestationsBySubject(ctx, subjects, &ret)
				if err != nil {
					return nil, fmt.Errorf("storing data in cache: %w", err)
				}
			}
		}
	}

	if opts.Query != nil {
		ret = opts.Query.Run(ret)
	}

	ret = limit(ret, opts.Limit)

	return ret, nil
}

// FetchAttestationsByPredicateType requests all attestations of a particular type
// from the configured repositories.
func (agent *Agent) FetchAttestationsByPredicateType(ctx context.Context, pt []attestation.PredicateType, optFn ...FetchOptionsFunc) ([]attestation.Envelope, error) {
	mutex := sync.Mutex{}
	ret := []attestation.Envelope{}

	// Filter the repos to get the fetchers
	repos := agent.fetcherRepos()
	if len(repos) == 0 {
		return nil, ErrNoFetcherConfigured
	}

	opts := agent.Options.Fetch
	opts.MaxReadSize = agent.Options.MaxReadSize
	for _, f := range optFn {
		f(&opts)
	}

	// Query the cache to see if we have cached attestations
	if agent.Options.UseCache && agent.Cache != nil {
		cachedAtts, err := agent.Cache.GetAttestationsByPredicateType(ctx, pt)
		if err != nil {
			return nil, fmt.Errorf("querying attestations cache: %w", err)
		}

		if cachedAtts != nil {
			ret = *cachedAtts
		}
	}

	// If the cache returned data, skip fetching here
	if len(ret) == 0 {
		t := throttler.New(agent.Options.ParallelFetches, len(repos))
		m := map[attestation.PredicateType]struct{}{}
		for _, predType := range pt {
			m[predType] = struct{}{}
		}
		q := attestation.NewQuery().WithFilter(&filters.PredicateTypeMatcher{
			PredicateTypes: m,
		})
		for _, r := range repos {
			go func(r attestation.Fetcher) {
				// Do not start a fetch the caller has already given up on
				if err := ctx.Err(); err != nil {
					t.Done(err)
					return
				}

				var err error
				var atts []attestation.Envelope

				if fr, ok := r.(attestation.FetcherByPredicateType); ok {
					atts, err = fr.FetchByPredicateType(ctx, opts, pt)
				} else {
					atts, err = r.Fetch(ctx, opts)
					if err == nil {
						atts = q.Run(atts)
					}
				}
				if err != nil {
					t.Done(err)
					return
				}

				mutex.Lock()
				ret = append(ret, atts...)
				mutex.Unlock()
				t.Done(nil)
			}(r)
			t.Throttle()
		}
		if err := errors.Join(t.Errs()...); err != nil {
			return nil, fmt.Errorf("fetch throttler error: %w", err)
		}
		if agent.Options.UseCache && agent.Cache != nil {
			err := agent.Cache.StoreAttestationsByPredicateType(ctx, pt, &ret)
			if err != nil {
				return nil, fmt.Errorf("storing data in cache: %w", err)
			}
		}
	}

	if opts.Query != nil {
		ret = opts.Query.Run(ret)
	}

	ret = limit(ret, opts.Limit)

	return ret, nil
}

// Store stores a list of envelopes in the configured storer repos
func (agent *Agent) Store(ctx context.Context, envelopes []attestation.Envelope, optFn ...StoreOptionsFunc) error {
	repos := agent.storerRepos()
	if len(repos) == 0 {
		return fmt.Errorf("no storer repositories configured")
	}

	opts := agent.Options.Store
	for _, f := range optFn {
		f(&opts)
	}

	// Every repository gets the envelopes even when another one failed
	errs := []error{}
	for _, repo := range repos {
		// Stop before the next repository once the caller has given up
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		if err := repo.Store(ctx, opts, envelopes); err != nil {
			errs = append(errs, fmt.Errorf("storing attestation: %w", err))
		}
	}
	return errors.Join(errs...)
}

// StoreFromFiles calls Store but takes a list of file paths which are parsed before
// sending them to any configured storage repositories.
func (agent *Agent) StoreFromFiles(ctx context.Context, paths []string, optFn ...StoreOptionsFunc) error {
	envs, err := envelope.Parsers.ParseFiles(paths)
	if err != nil {
		return err
	}
	return agent.Store(ctx, envs, optFn...)
}

// limit cuts a list of attestations to the most a fetch asked for. A limit
// of zero, or less, is no limit, and one larger than the list leaves the
// list as it is: the limit is the most to return, not how many there are.
func limit(envs []attestation.Envelope, n int) []attestation.Envelope {
	if n <= 0 || n >= len(envs) {
		return envs
	}
	return envs[:n]
}
