// Copyright (c) Microsoft Corporation.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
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

func TestArchiveSignaturesWithoutCatalog(t *testing.T) {
	signingType, dry, temp := *signType, *dryRun, *tempDir
	t.Cleanup(func() { *signType, *dryRun, *tempDir = signingType, dry, temp })
	*tempDir = t.TempDir()
	for _, tt := range []struct {
		name, signType string
		dryRun         bool
	}{
		{"go.test.windows-arm64.zip", "test", false},
		{"go.test.windows-arm64.zip", "real", true},
		{"go.test.linux-amd64.tar.gz", "real", false},
		{"go.test.darwin-arm64.tar.gz", "real", false},
	} {
		t.Run(tt.name+"/"+tt.signType, func(t *testing.T) {
			*signType, *dryRun = tt.signType, tt.dryRun
			path := filepath.Join(t.TempDir(), tt.name)
			if err := os.WriteFile(path, []byte("archive"), 0o666); err != nil {
				t.Fatal(err)
			}
			a, err := newArchive(path)
			if err != nil {
				t.Fatal(err)
			}
			files, err := a.prepareArchiveSignatures(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if len(files) != 1 || files[0].fullPath != a.sigPath() || a.catalogPath != "" {
				t.Fatalf("expected only the PGP signing request, got %v", files)
			}
		})
	}
}

func TestWindowsArchiveCatalog(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("requires the Windows SDK")
	}
	if _, err := exec.LookPath("makecat.exe"); errors.Is(err, exec.ErrNotFound) {
		t.Skip("requires Windows SDK MakeCat on PATH")
	} else if err != nil {
		t.Fatal(err)
	}
	signingType, dry, dest := *signType, *dryRun, *destinationDir
	t.Cleanup(func() { *signType, *dryRun, *destinationDir = signingType, dry, dest })
	*signType, *dryRun = "real", false
	*destinationDir = t.TempDir()
	const name = "go.test.windows-arm64.zip"
	a := &archive{name: name, path: filepath.Join(t.TempDir(), name), workDir: t.TempDir(), archiveType: zipArchive}
	if err := withZipCreate(a.path, func(zw *zip.Writer) error {
		w, err := zw.Create("go/bin/go.exe")
		if err != nil {
			return err
		}
		_, err = io.WriteString(w, "original executable")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	entries, err := a.prepareEntriesToSign(ctx)
	if err != nil || len(entries) != 1 {
		t.Fatalf("preparing executable: %v, %v", entries, err)
	}
	if err := os.WriteFile(entries[0].fullPath, []byte("replacement executable"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := a.repackSignedEntries(ctx); err != nil {
		t.Fatal(err)
	}

	files, err := a.prepareArchiveSignatures(ctx)
	if err != nil || len(files) != 2 || files[0].fullPath != a.sigPath() {
		t.Fatalf("preparing archive signatures: %v, %v", files, err)
	}
	if f := files[1]; filepath.Base(f.fullPath) != name+".cat" || f.authenticode != entries[0].authenticode {
		t.Fatalf("unexpected catalog signing request: %+v", f)
	}
	if err := a.copyToDestination(ctx); err != nil {
		t.Fatal(err)
	}
	// Check the catalog as a Windows consumer would, against the ZIP that will be published.
	const check = `$ErrorActionPreference = 'Stop'
$catalog = $env:TEST_ZIP + '.cat'
$published = Test-FileCatalog -Path $env:TEST_ZIP -CatalogFilePath $catalog -Detailed
$original = Test-FileCatalog -Path $env:ORIGINAL_ZIP -CatalogFilePath $catalog -Detailed
"$($published.Status) $($published.HashAlgorithm) $($published.CatalogItems.Keys) $($original.Status)"`
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", check)
	cmd.Dir = *destinationDir
	cmd.Env = append(cmd.Environ(), "PSModulePath=", "TEST_ZIP="+name, "ORIGINAL_ZIP="+a.path)
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "Valid SHA256 "+name+" ValidationFailed" {
		t.Fatalf("checking the catalog against the repacked ZIP: %s (%v)", out, err)
	}
}
