param(
    [string]$Name,                 # Partner Center > Product identity > Package/Identity/Name
    [string]$Publisher,            # Package/Identity/Publisher, e.g. CN=XXXXXXXX-XXXX-...
    [string]$PublisherDisplayName, # Package/Properties/PublisherDisplayName
    [string]$Version               # 3 or 4 numeric parts, e.g. 2.1.25 or 2.1.25.0; the 4th (revision) must be 0, the Store reserves it
)
$ErrorActionPreference = 'Stop'
$manifest = Join-Path (Split-Path -Parent $PSScriptRoot) 'src\OpsDesk.App\Package.appxmanifest'

function Assert-StoreVersion([string]$Text) {
    if ($Text -notmatch '^\d+(\.\d+){2,3}$') { throw "Version '$Text' must be 3 or 4 numeric parts (A.B.C or A.B.C.0)." }
    $parts = $Text.Split('.') | ForEach-Object { [int64]$_ }
    if ($parts.Count -gt 4) { throw "Version '$Text' has more than 4 parts." }
    if ($parts | Where-Object { $_ -gt 65535 }) { throw "Version '$Text': every part must be <= 65535." }
    if ($parts[0] -eq 0) { throw "Version '$Text': the Store does not accept major version 0." }
    if ($parts.Count -eq 4 -and $parts[3] -ne 0) { throw "Version '$Text': the revision (4th part) must be 0; the Store reserves it." }
    return "$($parts[0]).$($parts[1]).$($parts[2]).0"
}

[xml]$xml = Get-Content $manifest -Raw
$ns = New-Object System.Xml.XmlNamespaceManager $xml.NameTable
$ns.AddNamespace('m', 'http://schemas.microsoft.com/appx/manifest/foundation/windows10')
$id = $xml.SelectSingleNode('//m:Identity', $ns)
if ($Name) { $id.SetAttribute('Name', $Name) }
if ($Publisher) { $id.SetAttribute('Publisher', $Publisher) }
if ($Version) { $id.SetAttribute('Version', (Assert-StoreVersion $Version)) }
if ($PublisherDisplayName) { $xml.SelectSingleNode('//m:Properties/m:PublisherDisplayName', $ns).InnerText = $PublisherDisplayName }

# Never write a manifest that still carries placeholders or an invalid version.
$publisherName = $xml.SelectSingleNode('//m:Properties/m:PublisherDisplayName', $ns).InnerText
foreach ($value in @($id.GetAttribute('Name'), $id.GetAttribute('Publisher'), $publisherName)) {
    if ($value -match 'REPLACE') { throw "Package identity still contains a REPLACE placeholder ('$value'). Pass the Partner Center values." }
}
Assert-StoreVersion $id.GetAttribute('Version') | Out-Null

$settings = New-Object System.Xml.XmlWriterSettings -Property @{ Indent = $true; Encoding = (New-Object System.Text.UTF8Encoding $false) }
$w = [System.Xml.XmlWriter]::Create($manifest, $settings); $xml.Save($w); $w.Close()
Write-Host "Identity: Name=$($id.GetAttribute('Name')) Publisher=$($id.GetAttribute('Publisher')) Version=$($id.GetAttribute('Version'))"
