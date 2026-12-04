// Copyright (c) Microsoft Corporation.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"archive/zip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWindowsArchiveCatalog(t *testing.T) {
	signingType, dry, project, dest := *signType, *dryRun, *signingCsprojDir, *destinationDir
	t.Cleanup(func() {
		*signType, *dryRun, *signingCsprojDir, *destinationDir = signingType, dry, project, dest
	})
	*signingCsprojDir = filepath.Join("..", "..", "..", "signing")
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

	for _, mode := range []struct {
		signType string
		dryRun   bool
	}{{"test", false}, {"real", true}} {
		*signType, *dryRun = mode.signType, mode.dryRun
		files, err := a.prepareArchiveSignatures(ctx)
		if err != nil || len(files) != 1 || files[0].fullPath != a.sigPath() || a.catalogPath != "" {
			t.Fatalf("mode %+v: expected only PGP signing input, got %v, %v", mode, files, err)
		}
	}
	stale := filepath.Join(*destinationDir, name+".cat")
	if err := os.WriteFile(stale, []byte("previous catalog"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := a.copyToDestination(ctx); err == nil || !strings.Contains(err.Error(), "previous catalog") {
		t.Fatalf("expected stale output to prevent replacing the ZIP: %v", err)
	}
	if err := os.Remove(stale); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		t.Log("real catalog creation requires Windows")
		return
	}
	*signType, *dryRun = "real", false
	files, err := a.prepareArchiveSignatures(ctx)
	if err != nil || len(files) != 2 {
		t.Fatalf("preparing archive signatures: %v, %v", files, err)
	}
	if f := files[1]; filepath.Base(f.fullPath) != name+".cat" || f.authenticode != entries[0].authenticode {
		t.Fatalf("unexpected catalog signing request: %+v", f)
	}
	// Without MicroBuild, the catalog must match the repacked ZIP but not pass the signature check.
	if err := a.copyToDestination(ctx); err == nil || !strings.Contains(err.Error(), "Invalid Authenticode signature") {
		t.Fatalf("expected a matching but unsigned catalog: %v", err)
	}
	if _, err := os.Stat(filepath.Join(*destinationDir, name+".cat")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unsigned catalog must not reach the output: %v", err)
	}
	if err := copyFile(a.repackedPath, a.path); err != nil {
		t.Fatal(err)
	}
	if err := a.windowsCatalog(ctx, "Verify"); err == nil || !strings.Contains(err.Error(), "Catalog does not match") {
		t.Fatalf("expected the original ZIP to fail the catalog hash check: %v", err)
	}
}
