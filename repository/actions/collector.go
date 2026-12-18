// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

// Package actions implements a collector that reads attestations from the
// artifacts of a GitHub Actions workflow run.
//
// Every artifact whose name carries one of the configured extensions is
// downloaded (GitHub always delivers artifacts as zip archives) and its
// contents are parsed by the filesystem collector, so every format and sidecar
// signature that collector understands is supported. Zip files found inside an
// artifact are expanded and scanned the same way.
//
// A run's artifacts are whatever its workflow uploaded, so one artifact
// never fails the run: what is over a limit, gone or unreadable is skipped
// and named by Skipped. A service bounds what it downloads (WithMaxTotalSize,
// WithMaxArtifacts, WithMaxInflatedSize), reads with the token it was
// handed alone (WithEnvironmentToken(false)) and leaves retrying to its own
// queue (WithRetries(0)). GitHub's refusals are an *APIError, so a token
// that may not read the run is told from a run that is not there.
package actions

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"

	"github.com/policylabs/attestation"
	"github.com/policylabs/signer"
	"github.com/policylabs/signer/key"
	"github.com/sirupsen/logrus"

	"github.com/policylabs/collector/filters"
	"github.com/policylabs/collector/internal/creds"
	"github.com/policylabs/collector/internal/readlimit"
	"github.com/policylabs/collector/repository/filesystem"
)

var TypeMoniker = "actions"

// Build is the factory function registered with the collector agent.
var Build = func(istr string) (attestation.Repository, error) {
	return New(WithRunURL(istr))
}

var (
	_ attestation.Fetcher                = (*Collector)(nil)
	_ attestation.FetcherBySubject       = (*Collector)(nil)
	_ attestation.FetcherByPredicateType = (*Collector)(nil)
)

// maxZipDepth bounds how deeply nested zip files are expanded. The artifact
// archive itself is level 1.
const maxZipDepth = 3

type Collector struct {
	Options Options
	Keys    []key.PublicKeyProvider

	// Verifier verifies the sigstore bundles found next to the files
	// read. When nil it is the verifier shared by the whole process.
	Verifier *signer.Verifier

	// apiBaseURL is the GitHub REST endpoint derived from Options.Host. It is
	// overridable in tests.
	apiBaseURL string

	// skipped names what the last fetch did not read of the run.
	skipped []string
}

// Skipped names the run's artifacts that the last fetch did not read,
// each with why: over the collector's limits (the read size of the fetch,
// MaxTotalSize, MaxArtifacts, MaxInflatedSize), gone since they were listed, or not an
// archive that could be read. A fetch returns what the others hold; this
// says it is not everything.
func (c *Collector) Skipped() []string {
	return slices.Clone(c.skipped)
}

// skip records an artifact the fetch leaves unread.
func (c *Collector) skip(name, why string) {
	logrus.Debugf("skipping artifact %q: %s", name, why)
	c.skipped = append(c.skipped, name+" ("+why+")")
}

// token is the token the collector reads with: the one it was given, or
// the environment's unless told not to look there.
func (c *Collector) token() string {
	if c.Options.Token != "" || c.Options.NoEnvironmentToken {
		return c.Options.Token
	}
	return creds.Token("", creds.GitHubEnvVars...)
}

func New(funcs ...optFn) (*Collector, error) {
	c := &Collector{Options: defaultOptions}
	for _, fn := range funcs {
		if err := fn(c); err != nil {
			return nil, err
		}
	}
	if c.Options.Extensions == nil {
		c.Options.Extensions = slices.Clone(defaultExtensions)
	}
	if err := c.Options.Validate(); err != nil {
		return nil, fmt.Errorf("validating options: %w", err)
	}
	if c.apiBaseURL == "" {
		c.apiBaseURL = apiBaseURL(c.Options.Host)
	}
	return c, nil
}

// SetKeys sets the keys used to verify detached signatures found next to the
// attestations in the artifacts.
func (c *Collector) SetKeys(keys []key.PublicKeyProvider) {
	c.Keys = keys
}

// SetVerifier sets the verifier of the sigstore bundles found next to
// the files in the artifacts.
func (c *Collector) SetVerifier(v *signer.Verifier) {
	c.Verifier = v
}

// ErrNoToken is returned by a fetch that has no token to read with:
// workflow run artifacts are never read anonymously.
var ErrNoToken = errors.New(
	"a token is required to read workflow run artifacts; set it with " +
		"WithToken or via the GITHUB_TOKEN environment variable",
)

// Fetch downloads the run's matching artifacts and returns the attestations
// found in them.
//
// One artifact does not fail the run: an artifact over a limit, gone since
// it was listed (they expire) or that is not an archive that can be read
// is left out and named by Skipped, and the fetch returns what the others
// hold. What fails the fetch is what asking again could change, or what
// the caller has to know: the run cannot be listed, the token is refused,
// GitHub does not answer.
func (c *Collector) Fetch(ctx context.Context, opts attestation.FetchOptions) ([]attestation.Envelope, error) {
	c.skipped = nil
	token := c.token()
	if token == "" {
		return nil, ErrNoToken
	}

	artifacts, err := c.listArtifacts(ctx, token)
	if err != nil {
		return nil, fmt.Errorf("listing artifacts of run %d: %w", c.Options.RunID, err)
	}

	maxSize := readlimit.Resolve(opts.MaxReadSize)
	ret := []attestation.Envelope{}
	var downloaded int64
	read := 0
	for _, a := range artifacts {
		if !c.wanted(a) {
			continue
		}
		switch {
		case c.Options.MaxArtifacts > 0 && read >= c.Options.MaxArtifacts:
			c.skip(a.Name, fmt.Sprintf("over the limit of %d artifacts", c.Options.MaxArtifacts))
			continue
		case a.SizeInBytes > maxSize:
			c.skip(a.Name, fmt.Sprintf("%d bytes, over the read limit of %d", a.SizeInBytes, maxSize))
			continue
		case c.Options.MaxTotalSize > 0 && downloaded+a.SizeInBytes > c.Options.MaxTotalSize:
			c.skip(a.Name, fmt.Sprintf("over the limit of %d bytes for the run", c.Options.MaxTotalSize))
			continue
		}
		data, err := c.downloadArtifact(ctx, token, a.ID, maxSize)
		if err != nil {
			// Gone since the listing, or larger than it said: this
			// artifact's alone. Anything else is the run's.
			var refusal *APIError
			switch {
			case errors.Is(err, errTooLarge):
				c.skip(a.Name, "larger than it was listed, over the read limit")
				continue
			case errors.As(err, &refusal) && (refusal.StatusCode == http.StatusNotFound || refusal.StatusCode == http.StatusGone):
				c.skip(a.Name, "no longer there")
				continue
			}
			return nil, fmt.Errorf("downloading artifact %q: %w", a.Name, err)
		}
		read++
		downloaded += int64(len(data))
		envs, err := c.readZip(ctx, remaining(opts, len(ret)), data, maxSize, 1)
		if err != nil {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("reading artifact %q: %w", a.Name, err)
			}
			// What is in an artifact is its uploader's: one that
			// cannot be read says nothing of the others.
			c.skip(a.Name, "not read: "+err.Error())
			continue
		}
		ret = append(ret, envs...)
		if limitReached(opts, len(ret)) {
			return ret[:opts.Limit], nil
		}
	}
	return ret, nil
}

// FetchBySubject returns the attestations whose subjects match any of the
// digests in subj.
func (c *Collector) FetchBySubject(ctx context.Context, opts attestation.FetchOptions, subj []attestation.Subject) ([]attestation.Envelope, error) {
	sets := make([]map[string]string, 0, len(subj))
	for _, s := range subj {
		sets = append(sets, s.GetDigest())
	}
	return c.Fetch(ctx, withFilter(opts, &filters.SubjectHashMatcher{HashSets: sets}))
}

// FetchByPredicateType returns the attestations whose predicate type is one
// of pts.
func (c *Collector) FetchByPredicateType(ctx context.Context, opts attestation.FetchOptions, pts []attestation.PredicateType) ([]attestation.Envelope, error) {
	types := make(map[attestation.PredicateType]struct{}, len(pts))
	for _, pt := range pts {
		types[pt] = struct{}{}
	}
	return c.Fetch(ctx, withFilter(opts, &filters.PredicateTypeMatcher{PredicateTypes: types}))
}

// withFilter returns a copy of opts whose query also applies f. The caller's
// query is left untouched.
func withFilter(opts attestation.FetchOptions, f attestation.Filter) attestation.FetchOptions {
	var set attestation.FilterSet
	if opts.Query != nil {
		set = slices.Clone(opts.Query.Filters)
	}
	opts.Query = &attestation.Query{Filters: append(set, f)}
	return opts
}

// remaining returns opts with the limit reduced by the attestations already
// collected, so nested reads stop as early as possible.
func remaining(opts attestation.FetchOptions, collected int) attestation.FetchOptions {
	if opts.Limit > 0 {
		opts.Limit -= collected
	}
	return opts
}

func limitReached(opts attestation.FetchOptions, collected int) bool {
	return opts.Limit > 0 && collected >= opts.Limit
}

// wanted reports whether an artifact should be downloaded: it must not have
// expired and its name must carry one of the configured extensions.
func (c *Collector) wanted(a artifact) bool {
	switch {
	case a.Expired:
		logrus.Debugf("skipping expired artifact %q", a.Name)
		return false
	case !hasExtension(a.Name, c.Options.Extensions):
		logrus.Debugf("skipping artifact %q: extension not in %v", a.Name, c.Options.Extensions)
		return false
	default:
		return true
	}
}

// readZip parses the attestations in a zip archive with the filesystem
// collector and, when zip is a configured extension, expands the zip files
// found inside it up to maxZipDepth levels deep. depth is the nesting level of
// the archive being read, the artifact archive itself being 1.
func (c *Collector) readZip(ctx context.Context, opts attestation.FetchOptions, data []byte, maxSize int64, depth int) ([]attestation.Envelope, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("opening zip archive: %w", err)
	}
	// An archive says how large each of its files is once inflated, and
	// inflating holds it to that: one that would inflate past the limit
	// is not opened.
	if limit := c.Options.MaxInflatedSize; limit > 0 {
		var inflated uint64
		for _, f := range zr.File {
			inflated += f.UncompressedSize64
			if inflated > uint64(limit) {
				return nil, fmt.Errorf("archive inflates past %d bytes: %w", limit, errTooLarge)
			}
		}
	}

	fsc, err := filesystem.New(
		filesystem.WithFS(zr), filesystem.WithKey(c.Keys...), filesystem.WithVerifier(c.Verifier),
	)
	if err != nil {
		return nil, fmt.Errorf("creating filesystem collector: %w", err)
	}
	fsc.Extensions = c.Options.fileExtensions()

	ret, err := fsc.Fetch(ctx, opts)
	if err != nil {
		return nil, err
	}
	if limitReached(opts, len(ret)) || !c.Options.expandZips() || depth >= maxZipDepth {
		return ret, nil
	}

	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !hasExtension(f.Name, []string{zipExtension}) {
			continue
		}
		logrus.Debugf("expanding nested archive %s", f.Name)
		nested, err := readZipEntry(f, maxSize)
		if err != nil {
			return nil, fmt.Errorf("reading nested archive %s: %w", f.Name, err)
		}
		envs, err := c.readZip(ctx, remaining(opts, len(ret)), nested, maxSize, depth+1)
		if err != nil {
			return nil, fmt.Errorf("reading nested archive %s: %w", f.Name, err)
		}
		ret = append(ret, envs...)
		if limitReached(opts, len(ret)) {
			return ret[:opts.Limit], nil
		}
	}
	return ret, nil
}

// readZipEntry returns the decompressed contents of a zip entry, refusing
// anything larger than maxSize. The limit is enforced while inflating, so the
// size recorded in the archive header is never trusted.
func readZipEntry(f *zip.File, maxSize int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close() //nolint:errcheck

	data, err := io.ReadAll(io.LimitReader(rc, maxSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxSize {
		return nil, fmt.Errorf("%s %w (%d bytes)", f.Name, errTooLarge, maxSize)
	}
	return data, nil
}
