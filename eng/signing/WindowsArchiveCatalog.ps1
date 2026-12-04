# Copyright (c) Microsoft Corporation.
# Use of this source code is governed by a BSD-style
# license that can be found in the LICENSE file.

param(
    [Parameter(Mandatory)][ValidateSet('Create', 'Verify')][string] $Action,
    [Parameter(Mandatory)][string] $ArchivePath
)

$ErrorActionPreference = 'Stop'
$catalog = "$ArchivePath.cat"
if ($Action -eq 'Create') {
    New-FileCatalog -Path $ArchivePath -CatalogFilePath $catalog -CatalogVersion 2.0 | Out-Null
} else {
    $result = Test-FileCatalog -Path $ArchivePath -CatalogFilePath $catalog -Detailed
    if ($result.Status -ne 'Valid') {
        throw "Catalog does not match ${ArchivePath}: $($result.Status)"
    }
    if ($result.Signature.Status -ne 'Valid') {
        throw "Invalid Authenticode signature on ${catalog}: $($result.Signature.StatusMessage)"
    }
}
