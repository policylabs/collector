// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"errors"
	"strings"

	"github.com/carabiner-dev/github"
	"github.com/policylabs/signer/key"
)

// What a collector reads of a release unless told otherwise. A release can
// carry a thousand assets of two gigabytes each, and whoever published it
// chose them: the defaults keep one nobody looked at first from filling the
// disk or the memory of the program reading it.
const (
	// DefaultMaxAssetSize is the largest attestation, or file published
	// beside one, that is read: the size a fetch reads by default.
	DefaultMaxAssetSize int64 = 7 << 20 // 7 MiB
	// DefaultMaxTotalSize is the most that is downloaded of one release.
	DefaultMaxTotalSize int64 = 256 << 20 // 256 MiB
	// DefaultMaxAssets is the most files that are downloaded of one release.
	DefaultMaxAssets = 500
	// DefaultMaxArtifactSize is the largest artifact that is read to check
	// a detached signature published beside it.
	DefaultMaxArtifactSize int64 = 256 << 20 // 256 MiB
)

var defaultOptions = Options{
	Tag:             "latest",
	Retries:         5,
	MaxAssetSize:    DefaultMaxAssetSize,
	MaxTotalSize:    DefaultMaxTotalSize,
	MaxAssets:       DefaultMaxAssets,
	MaxArtifactSize: DefaultMaxArtifactSize,
}

type optFn = func(*Collector) error

type Options struct {
	RepoURL string
	Tag     string
	// Token authenticates GitHub API requests. It is required to upload
	// attestations (Store) and to read from private releases. When empty, the
	// GITHUB_TOKEN / GH_TOKEN environment variables are used as a fallback,
	// unless NoEnvironmentToken is set.
	Token string
	// NoEnvironmentToken stops the fall back to the environment's token:
	// with no Token the release is read unauthenticated. For a program that
	// reads releases for others and must never do it with a token of its
	// own that happens to be in its environment.
	NoEnvironmentToken bool
	// Retries is the number of additional attempts (with exponential backoff)
	// made for each release API request, both when reading a release (fetch)
	// and when uploading attestations (store).
	Retries uint

	// Extensions are the file extensions (without the dot) of the release
	// assets attestations are read from. When nil, the filesystem
	// collector's defaults are used. Signature and certificate sidecars are
	// always downloaded along with them.
	Extensions []string

	// MaxAssetSize is the largest attestation, or file published beside
	// one (a signature, a certificate), in bytes, that is downloaded and
	// read. A larger one is skipped (see Collector.Skipped). Zero is no
	// limit.
	MaxAssetSize int64
	// MaxTotalSize is the most, in bytes, that is downloaded of the
	// release; the files that do not fit are skipped. Zero is no limit.
	MaxTotalSize int64
	// MaxAssets is the most files that are downloaded of the release; the
	// rest are skipped. Zero is no limit.
	MaxAssets int
	// MaxArtifactSize is the largest artifact, in bytes, that is read to
	// check a detached signature published beside it: the artifact is
	// read whole to be verified and hashed. A larger one is not read and
	// its signature yields no attestation. Zero is no limit.
	MaxArtifactSize int64
}

// WithInitURL is specially crafte
func WithReleaseURL(locator string) optFn {
	return func(c *Collector) error {
		repo, release, _ := strings.Cut(locator, "@")

		url, err := github.RepoFromString(repo)
		if err != nil {
			return err
		}
		c.Options.RepoURL = url

		if release != "" {
			c.Options.Tag = release
		}
		return nil
	}
}

func WithRepo(repo string) optFn {
	return func(c *Collector) error {
		url, err := github.RepoFromString(repo)
		if err != nil {
			return err
		}
		c.Options.RepoURL = url
		return nil
	}
}

func WithTag(tag string) optFn {
	return func(c *Collector) error {
		c.Options.Tag = tag
		return nil
	}
}

func WithKey(keys ...key.PublicKeyProvider) optFn {
	return func(c *Collector) error {
		c.Keys = append(c.Keys, keys...)
		return nil
	}
}

// WithToken sets the access token used to authenticate against GitHub. It is
// required to upload attestations to a release and to read from private
// releases. When unset, the GITHUB_TOKEN / GH_TOKEN environment variables are
// used as a fallback.
func WithToken(token string) optFn {
	return func(c *Collector) error {
		c.Options.Token = token
		return nil
	}
}

// WithRetries sets how many times a release request is retried (with
// exponential backoff) before giving up, for both fetch and store operations.
// Zero disables retries.
// WithExtensions sets the file extensions (without the dot) of the release
// assets attestations are read from, replacing the filesystem defaults.
func WithExtensions(exts []string) optFn {
	return func(c *Collector) error {
		c.Options.Extensions = exts
		return nil
	}
}

// WithEnvironmentToken says whether a collector given no token falls back
// to the GITHUB_TOKEN / GH_TOKEN environment variables. It does unless told
// not to.
func WithEnvironmentToken(use bool) optFn {
	return func(c *Collector) error {
		c.Options.NoEnvironmentToken = !use
		return nil
	}
}

// WithMaxAssetSize sets the largest attestation, or file published beside
// one, in bytes, that is downloaded and read. Zero is no limit.
func WithMaxAssetSize(size int64) optFn {
	return func(c *Collector) error {
		c.Options.MaxAssetSize = size
		return nil
	}
}

// WithMaxTotalSize sets the most, in bytes, that is downloaded of the
// release. Zero is no limit.
func WithMaxTotalSize(size int64) optFn {
	return func(c *Collector) error {
		c.Options.MaxTotalSize = size
		return nil
	}
}

// WithMaxAssets sets the most files that are downloaded of the release.
// Zero is no limit.
func WithMaxAssets(n int) optFn {
	return func(c *Collector) error {
		c.Options.MaxAssets = n
		return nil
	}
}

// WithMaxArtifactSize sets the largest artifact, in bytes, that is read to
// check a detached signature published beside it. Zero is no limit.
func WithMaxArtifactSize(size int64) optFn {
	return func(c *Collector) error {
		c.Options.MaxArtifactSize = size
		return nil
	}
}

func WithRetries(n uint) optFn {
	return func(c *Collector) error {
		c.Options.Retries = n
		return nil
	}
}

func (o *Options) Validate() error {
	errs := []error{}
	if o.RepoURL == "" {
		errs = append(errs, errors.New("no repository URL set"))
	}
	if o.MaxAssetSize < 0 || o.MaxTotalSize < 0 || o.MaxAssets < 0 || o.MaxArtifactSize < 0 {
		errs = append(errs, errors.New("a size or count limit is negative"))
	}
	return errors.Join(errs...)
}
