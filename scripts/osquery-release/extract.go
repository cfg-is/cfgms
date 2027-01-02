// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/cfgis/cfgms/pkg/modules/bundle"
)

const (
	arMagic      = "!<arch>\n"
	arHeaderSize = 60
	// debDataMember holds the files of a .deb package.
	debDataMember = "data.tar.gz"
)

var errNoMember = errors.New("the archive does not hold the pinned file")

// extractMember returns the content of the one file named member. A name inside
// the archive is only compared, it never becomes a path on this machine.
func extractMember(archiveName string, archive []byte, member string) ([]byte, error) {
	switch {
	case strings.HasSuffix(archiveName, ".deb"):
		data, err := arMember(archive, debDataMember)
		if err != nil {
			return nil, err
		}
		return tarGzMember(data, member)
	case strings.HasSuffix(archiveName, ".tar.gz"):
		return tarGzMember(archive, member)
	case strings.HasSuffix(archiveName, ".zip"):
		return zipMember(archive, member)
	}
	return nil, errors.New("unknown archive type")
}

// arMember returns one member of an ar archive, the outer format of a .deb.
func arMember(archive []byte, name string) ([]byte, error) {
	rest, ok := bytes.CutPrefix(archive, []byte(arMagic))
	if !ok {
		return nil, errors.New("not an ar archive")
	}
	for len(rest) >= arHeaderSize {
		header := rest[:arHeaderSize]
		rest = rest[arHeaderSize:]
		size, err := strconv.ParseInt(strings.TrimSpace(string(header[48:58])), 10, 64)
		if err != nil || size < 0 || size > int64(len(rest)) || string(header[58:]) != "`\n" {
			return nil, errors.New("damaged ar archive")
		}
		if strings.TrimSuffix(strings.TrimSpace(string(header[:16])), "/") == name {
			return rest[:size], nil
		}
		// Members start at even offsets.
		rest = rest[min(size+size%2, int64(len(rest))):]
	}
	return nil, errNoMember
}

func tarGzMember(archive []byte, member string) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	for files := tar.NewReader(gz); ; {
		header, err := files.Next()
		if errors.Is(err, io.EOF) {
			return nil, errNoMember
		}
		if err != nil {
			return nil, err
		}
		if header.Name != member {
			continue
		}
		if header.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("%s is not a regular file", member)
		}
		return readCapped(files, bundle.MaxBundleFileBytes)
	}
}

func zipMember(archive []byte, member string) ([]byte, error) {
	files, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, err
	}
	for _, file := range files.File {
		if file.Name != member {
			continue
		}
		if !file.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file", member)
		}
		content, err := file.Open()
		if err != nil {
			return nil, err
		}
		defer func() { _ = content.Close() }()
		return readCapped(content, bundle.MaxBundleFileBytes)
	}
	return nil, errNoMember
}
