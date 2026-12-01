<#
.SYNOPSIS
  Generates the ECDSA P-256 key pair that signs release checksums (SHA256SUMS.txt.sig).
.DESCRIPTION
  1. Put the PUBLIC key in ProjectInfo.UpdateSigningPublicKey (src/OpsDesk.Core/Updates/UpdateChecker.cs).
  2. Store the PRIVATE key as the repository Actions secret UPDATE_SIGNING_KEY. Never commit it.
  Once the public key is embedded, the updater refuses releases without a valid signature.
#>
$ecdsa = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::NamedCurves.nistP256)
Write-Host "PUBLIC KEY (embed in code):"
Write-Host ([Convert]::ToBase64String($ecdsa.ExportSubjectPublicKeyInfo()))
Write-Host ""
Write-Host "PRIVATE KEY (Actions secret UPDATE_SIGNING_KEY; keep secret):"
Write-Host ([Convert]::ToBase64String($ecdsa.ExportPkcs8PrivateKey()))
