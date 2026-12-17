# Publishes Sure Browser (self-contained win-x64) and builds the per-user MSI with WiX 6.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$version = "1.2.0"
$publishDir = Join-Path $root "publish\win-x64"
$artifactDir = Join-Path $root "artifacts"
$msiPath = Join-Path $artifactDir "SureBrowser-$version-x64.msi"
New-Item -ItemType Directory -Force $artifactDir | Out-Null

dotnet publish src/SureBrowser/SureBrowser.csproj -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=false -p:DebugType=none -p:DebugSymbols=false -o $publishDir --nologo
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed with exit code $LASTEXITCODE" }

$wix = Join-Path $HOME ".dotnet\tools\wix.exe"
if (-not (Test-Path $wix)) { $wix = "wix" }
& $wix build installer/SureBrowser.wxs -arch x64 `
    -d "PublishDir=$publishDir" `
    -d "IconPath=$(Join-Path $root 'src\SureBrowser\Assets\sure.ico')" `
    -o $msiPath
if ($LASTEXITCODE -ne 0) { throw "wix build failed with exit code $LASTEXITCODE" }

$hash = (Get-FileHash $msiPath -Algorithm SHA256).Hash.ToLowerInvariant()
"$hash  SureBrowser-$version-x64.msi" | Set-Content -Encoding ascii (Join-Path $artifactDir "SHA256SUMS.txt")
Write-Output "MSI: $msiPath ($([math]::Round((Get-Item $msiPath).Length / 1MB, 1)) MB)"
Write-Output "SHA256: $hash"
