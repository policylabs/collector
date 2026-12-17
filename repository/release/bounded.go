// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// opOpen names the operation in the errors of Open.
const opOpen = "open"

// errArtifactTooLarge is the refusal to read an artifact larger than the
// collector reads to check a signature.
var errArtifactTooLarge = errors.New("the artifact is larger than the collector reads")

// boundedFS is a release as the collector lets its driver read it. The
// release's own file system reads from GitHub whatever was not downloaded,
// whole and one file at a time, so reading through it has no bound. This
// one has two:
//
//   - of the files the collector downloads (attestations and what is
//     published beside them, by their extension), only the downloaded ones
//     are there. One the limits left out, or that failed to download, is
//     not listed and cannot be opened: it is skipped;
//   - any other file, an artifact, is listed, so a signature finds the
//     artifact it is of, and is opened only up to a size.
type boundedFS struct {
	inner fs.FS
	// downloaded is the directory holding the files that were downloaded.
	downloaded string
	// extensions are those of the files the collector downloads.
	extensions []string
	// maxArtifact is the largest other file that is opened; zero is any.
	maxArtifact int64
	// skipped are the files of those extensions that were not downloaded.
	skipped []string
}

var (
	_ fs.FS        = (*boundedFS)(nil)
	_ fs.ReadDirFS = (*boundedFS)(nil)
	_ fs.StatFS    = (*boundedFS)(nil)
)

// newBoundedFS wraps a release's file system, working out once which of
// the files it should have downloaded are missing.
func newBoundedFS(inner fs.FS, downloaded string, extensions []string, maxArtifact int64) (*boundedFS, error) {
	b := &boundedFS{inner: inner, downloaded: downloaded, extensions: extensions, maxArtifact: maxArtifact}
	entries, err := fs.ReadDir(inner, ".")
	if err != nil {
		return nil, fmt.Errorf("listing the release: %w", err)
	}
	for _, e := range entries {
		if b.isDownloadKind(e.Name()) && !b.wasDownloaded(e.Name()) {
			b.skipped = append(b.skipped, e.Name())
		}
	}
	slices.Sort(b.skipped)
	return b, nil
}

// isDownloadKind tells a file the collector downloads, by its extension.
func (b *boundedFS) isDownloadKind(name string) bool {
	ext := strings.TrimPrefix(filepath.Ext(name), ".")
	return ext != "" && slices.Contains(b.extensions, ext)
}

// wasDownloaded tells whether a file is among the downloaded ones.
func (b *boundedFS) wasDownloaded(name string) bool {
	if b.downloaded == "" || name != filepath.Base(name) {
		return false
	}
	info, err := os.Stat(filepath.Join(b.downloaded, name))
	return err == nil && info.Mode().IsRegular()
}

func (b *boundedFS) isSkipped(name string) bool {
	_, found := slices.BinarySearch(b.skipped, name)
	return found
}

// ReadDir lists the release without the files that were skipped.
func (b *boundedFS) ReadDir(name string) ([]fs.DirEntry, error) {
	entries, err := fs.ReadDir(b.inner, name)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(entries, func(e fs.DirEntry) bool {
		return b.isSkipped(e.Name())
	}), nil
}

// Stat describes a file of the release; a skipped one does not exist.
func (b *boundedFS) Stat(name string) (fs.FileInfo, error) {
	if b.isSkipped(name) {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
	}
	return fs.Stat(b.inner, name)
}

// Open opens a file of the release: a downloaded one, or an artifact no
// larger than the collector reads.
func (b *boundedFS) Open(name string) (fs.File, error) {
	if b.isSkipped(name) {
		return nil, &fs.PathError{Op: opOpen, Path: name, Err: fs.ErrNotExist}
	}
	if name != "." && b.maxArtifact > 0 && !b.isDownloadKind(name) {
		info, err := fs.Stat(b.inner, name)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() && info.Size() > b.maxArtifact {
			return nil, &fs.PathError{Op: opOpen, Path: name, Err: fmt.Errorf(
				"%w: %d bytes, the most is %d", errArtifactTooLarge, info.Size(), b.maxArtifact,
			)}
		}
	}
	// A downloaded file is read from where it was downloaded to and from
	// nowhere else: if it is gone (the collector was closed) it is not
	// fetched again.
	if name != "." && b.isDownloadKind(name) {
		if name != filepath.Base(name) || b.downloaded == "" {
			return nil, &fs.PathError{Op: opOpen, Path: name, Err: fs.ErrNotExist}
		}
		f, err := os.Open(filepath.Join(b.downloaded, name))
		if err != nil {
			return nil, &fs.PathError{Op: opOpen, Path: name, Err: fs.ErrNotExist}
		}
		return f, nil
	}
	return b.inner.Open(name)
}
