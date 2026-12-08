// Copyright (c) Microsoft Corporation.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"archive/tar"
	"archive/zip"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestArchiveCatalogToolErrors(t *testing.T) {
	signingType, dry, temp := *signType, *dryRun, *tempDir
	t.Cleanup(func() { *signType, *dryRun, *tempDir = signingType, dry, temp })
	*tempDir = t.TempDir()
	for _, tt := range []struct {
		name, signType string
		dryRun         bool
		brokenTool     bool
		wantErr        bool
	}{
		{name: "missing during test signing", signType: "test"},
		{name: "missing during dry run", signType: "real", dryRun: true},
		{name: "missing during real signing", signType: "real", wantErr: true},
		{name: "installed but broken", signType: "test", brokenTool: true, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			bin := t.TempDir()
			t.Setenv("PATH", bin)
			if tt.brokenTool {
				if err := os.WriteFile(filepath.Join(bin, "makecat.exe"), []byte("not an executable"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			*signType, *dryRun = tt.signType, tt.dryRun
			path := filepath.Join(t.TempDir(), "go.test.src.tar.gz")
			if err := os.WriteFile(path, []byte("archive"), 0o666); err != nil {
				t.Fatal(err)
			}
			a, err := newArchive(path)
			if err != nil {
				t.Fatal(err)
			}
			files, err := a.prepareArchiveSignatures(t.Context())
			if info, statErr := os.Stat(filepath.Join(a.workDir, "archive.cdf")); statErr != nil || info.Size() == 0 {
				t.Fatalf("expected a catalog definition even without a working MakeCat: %v", statErr)
			}
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected a MakeCat error")
				}
				if !tt.brokenTool && !errors.Is(err, exec.ErrNotFound) {
					t.Fatalf("expected a missing MakeCat error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(files) != 1 || files[0].fullPath != a.sigPath() || a.catalogPath != "" {
				t.Fatalf("expected only the PGP signing request, got %v", files)
			}
		})
	}
}

func TestArchiveCatalog(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("requires the Windows SDK")
	}
	if _, err := exec.LookPath("makecat.exe"); errors.Is(err, exec.ErrNotFound) {
		t.Skip("requires Windows SDK MakeCat on PATH")
	} else if err != nil {
		t.Fatal(err)
	}
	signingType, dry, dest, temp := *signType, *dryRun, *destinationDir, *tempDir
	t.Cleanup(func() { *signType, *dryRun, *destinationDir, *tempDir = signingType, dry, dest, temp })
	*tempDir = t.TempDir()
	for _, tt := range []struct {
		name, signType string
		dryRun         bool
	}{
		{"go.test.windows-arm64.zip", "real", false},
		{"go.test.linux-amd64.tar.gz", "real", false},
		{"go.test.darwin-arm64.tar.gz", "real", false},
		{"go.test.src.tar.gz", "real", false},
		{"go.testsign.windows-arm64.zip", "test", false},
		{"go.dryrun.src.tar.gz", "real", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			name := tt.name
			*signType, *dryRun, *destinationDir = tt.signType, tt.dryRun, t.TempDir()
			a, err := newArchive(filepath.Join(t.TempDir(), name))
			if err != nil {
				t.Fatal(err)
			}
			prepareTestArchive(t, a)
			files, err := a.prepareArchiveSignatures(t.Context())
			if err != nil || len(files) != 2 || files[0].fullPath != a.sigPath() {
				t.Fatalf("preparing archive signatures: %v, %v", files, err)
			}
			if f := files[1]; filepath.Base(f.fullPath) != name+".cat" || f.authenticode != windowsSigningProfile {
				t.Fatalf("unexpected catalog signing request: %+v", f)
			}
			rehearsal := tt.signType == "test" || tt.dryRun
			if rehearsal {
				if err := sign(t.Context(), "4-Sigs", files); err != nil {
					t.Fatal(err)
				}
			}
			if err := a.copyToDestination(t.Context()); err != nil {
				t.Fatal(err)
			}
			catalog := filepath.Join(*destinationDir, name+".cat")
			if rehearsal {
				if _, err := os.Stat(catalog); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("unsigned catalog must stay in the working directory: %v", err)
				}
				catalog = files[1].fullPath
			}
			if a.repackedPath == "" {
				// For Linux and source the input is the final archive. Change a byte in
				// the input so it can serve as the negative control, like a pre-repack ZIP.
				data, err := os.ReadFile(a.path)
				if err != nil {
					t.Fatal(err)
				}
				data[0] ^= 1
				if err := os.WriteFile(a.path, data, 0o666); err != nil {
					t.Fatal(err)
				}
			}
			const check = `$ErrorActionPreference = 'Stop'
$published = Test-FileCatalog -Path $env:TEST_ARCHIVE -CatalogFilePath $env:TEST_CATALOG -Detailed
$other = Test-FileCatalog -Path $env:OTHER_ARCHIVE -CatalogFilePath $env:TEST_CATALOG -Detailed
"$($published.Status) $($published.HashAlgorithm) $($published.CatalogItems.Keys) $($other.Status)"`
			cmd := exec.CommandContext(t.Context(), "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", check)
			cmd.Dir = *destinationDir
			cmd.Env = append(cmd.Environ(), "PSModulePath=", "TEST_ARCHIVE="+name, "OTHER_ARCHIVE="+a.path, "TEST_CATALOG="+catalog)
			out, err := cmd.CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != "Valid SHA256 "+name+" ValidationFailed" {
				t.Fatalf("checking the published archive against its catalog: %s (%v)", out, err)
			}
		})
	}
}

func prepareTestArchive(t *testing.T, a *archive) {
	t.Helper()
	writeZip := func(path, entry, contents string) error {
		return withZipCreate(path, func(zw *zip.Writer) error {
			w, err := zw.Create(entry)
			if err != nil {
				return err
			}
			_, err = io.WriteString(w, contents)
			return err
		})
	}
	const original = "original executable"
	if a.archiveType == zipArchive {
		if err := writeZip(a.path, "go/bin/go.exe", original); err != nil {
			t.Fatal(err)
		}
	} else if err := withTarGzCreate(a.path, func(tw *tar.Writer) error {
		err := tw.WriteHeader(&tar.Header{Name: "go/bin/go", Mode: 0o755, Size: int64(len(original))})
		if err != nil {
			return err
		}
		_, err = io.WriteString(tw, original)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if a.archiveType != zipArchive && !a.archiveMacOS {
		return
	}
	entries, err := a.prepareEntriesToSign(t.Context())
	if err != nil || len(entries) != 1 {
		t.Fatalf("preparing executable: %v, %v", entries, err)
	}
	const replacement = "replacement executable"
	if a.archiveMacOS {
		if err := writeZip(entries[0].fullPath, "go", replacement); err != nil {
			t.Fatal(err)
		}
		if _, err := a.prepareIndividualNotarize(t.Context()); err != nil {
			t.Fatal(err)
		}
	} else if err := os.WriteFile(entries[0].fullPath, []byte(replacement), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := a.repackSignedEntries(t.Context()); err != nil {
		t.Fatal(err)
	}
}
