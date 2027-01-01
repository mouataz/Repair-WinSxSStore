<#
.SYNOPSIS
    Construit dist\Repair-WinSxSStore.exe sous Windows et, au choix, le signe (Authenticode).
.PARAMETER CertificateThumbprint
    Empreinte d'un certificat de signature de code présent dans le magasin Windows.
.EXAMPLE
    .\packaging\build.ps1
.EXAMPLE
    .\packaging\build.ps1 -CertificateThumbprint '<EMPREINTE>'
.NOTES
    Prérequis : Python 3.12 64 bits (python.org) avec tcl/tk. Python 3.12 prend en charge Windows 8.1 /
    Server 2012 R2 et suivants. Lancer dans une console administrateur pour exécuter tous les tests.
#>
[CmdletBinding()]
param(
    [string]$CertificateThumbprint,
    [string]$TimestampServer = 'http://timestamp.digicert.com'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
Push-Location $root
try {
    $venv = Join-Path $root '.venv'
    if (-not (Test-Path $venv)) { & py -3.12 -m venv $venv; if ($LASTEXITCODE) { throw 'Python 3.12 introuvable.' } }
    $python = Join-Path $venv 'Scripts\python.exe'
    & $python -m pip install --quiet -r packaging\requirements-build.txt
    if ($LASTEXITCODE) { throw 'Installation de PyInstaller en échec.' }
    & $python -m unittest
    if ($LASTEXITCODE) { throw 'Tests en échec : construction annulée.' }
    & $python -m PyInstaller --noconfirm --clean packaging\Repair-WinSxSStore.spec
    if ($LASTEXITCODE) { throw 'Construction en échec.' }

    $exe = Join-Path $root 'dist\Repair-WinSxSStore.exe'
    if ($CertificateThumbprint) {
        $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert |
            Where-Object { $_.Thumbprint -eq $CertificateThumbprint } | Select-Object -First 1
        if (-not $cert) { throw 'Certificat de signature introuvable.' }
        $r = Set-AuthenticodeSignature -FilePath $exe -Certificate $cert -HashAlgorithm SHA256 -IncludeChain All -TimestampServer $TimestampServer
        if ($r.Status -ne 'Valid') { throw "Signature : $($r.Status) $($r.StatusMessage)" }
    }
    Get-FileHash $exe -Algorithm SHA256 | Format-List Path, Hash
}
finally { Pop-Location }
