# Build and sign the NexTrace agent MSI on Windows with WiX Toolset 3.x and the Windows SDK signtool.
#   .\build-msi.ps1 -Version 1.0.0 -Exe ..\..\dist\nextrace-agent.exe -CertThumbprint <code-signing cert thumbprint>
param(
  [Parameter(Mandatory = $true)][string]$Version,
  [Parameter(Mandatory = $true)][string]$Exe,
  [string]$CertThumbprint = "",
  [string]$TimestampUrl = "http://timestamp.digicert.com"
)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$bin = Split-Path -Parent (Resolve-Path $Exe)
$out = Join-Path $bin "NexTraceAgentSetup-x64.msi"
if ($CertThumbprint) {
  signtool sign /sha1 $CertThumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 $Exe
}
candle -nologo -arch x64 -dVersion=$Version -dBinDir=$bin -out (Join-Path $env:TEMP "agent.wixobj") (Join-Path $here "nextrace-agent.wxs")
light -nologo -out $out (Join-Path $env:TEMP "agent.wixobj")
if ($CertThumbprint) {
  signtool sign /sha1 $CertThumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 $out
  signtool verify /pa $out
} else {
  Write-Warning "MSI is UNSIGNED. Sign it before distributing it to endpoints."
}
Write-Host "built $out"
