param([string]$OutputPath)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
$workspaceRoot = Split-Path (Split-Path $projectRoot -Parent) -Parent
$toolRoot = Join-Path $workspaceRoot 'work\tooling\windows'
if (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'vendor\Microsoft.Web.WebView2.Core.dll')) { $toolRoot = Join-Path $PSScriptRoot 'vendor' }
$webRoot = Join-Path $projectRoot 'web'
if (-not $OutputPath) {
    $outputRoot = Join-Path $projectRoot 'outputs'
    if ((Split-Path (Split-Path $projectRoot -Parent) -Leaf) -eq 'work') { $outputRoot = Join-Path $workspaceRoot 'outputs' }
    $OutputPath = Join-Path $outputRoot '密码箱-v4.3.3.exe'
}
$OutputPath = [IO.Path]::GetFullPath($OutputPath)
New-Item -ItemType Directory -Force -Path (Split-Path $OutputPath -Parent) | Out-Null
$archivePath = Join-Path $toolRoot 'web.zip'
Add-Type -AssemblyName System.IO.Compression
$archiveFile = [IO.File]::Open($archivePath, [IO.FileMode]::Create)
$archive = [IO.Compression.ZipArchive]::new($archiveFile, [IO.Compression.ZipArchiveMode]::Create)
try {
    Get-ChildItem -LiteralPath $webRoot -File -Recurse | ForEach-Object {
        $relative = $_.FullName.Substring($webRoot.Length + 1).Replace('\','/')
        $entry = $archive.CreateEntry($relative, [IO.Compression.CompressionLevel]::Optimal)
        $outputStream = $entry.Open()
        $inputStream = [IO.File]::OpenRead($_.FullName)
        try { $inputStream.CopyTo($outputStream) } finally { $inputStream.Dispose(); $outputStream.Dispose() }
    }
} finally { $archive.Dispose(); $archiveFile.Dispose() }
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$compileArguments = @('/nologo','/target:winexe','/platform:x64','/optimize+',"/out:$OutputPath", "/win32manifest:$(Join-Path $PSScriptRoot 'app.manifest')", "/win32icon:$(Join-Path $toolRoot 'app.ico')", '/r:System.dll','/r:System.Core.dll','/r:System.Drawing.dll','/r:System.Windows.Forms.dll','/r:System.Web.Extensions.dll','/r:System.IO.Compression.dll',"/r:$(Join-Path $toolRoot 'Microsoft.Web.WebView2.Core.dll')","/r:$(Join-Path $toolRoot 'Microsoft.Web.WebView2.WinForms.dll')", "/resource:$archivePath,web.zip", "/resource:$(Join-Path $PSScriptRoot 'desktop-bridge.js'),desktop-bridge.js", "/resource:$(Join-Path $toolRoot 'app.ico'),native.app.ico")
foreach ($library in @('Microsoft.Web.WebView2.Core.dll','Microsoft.Web.WebView2.WinForms.dll','WebView2Loader.dll')) { $compileArguments += "/resource:$(Join-Path $toolRoot $library),native.$library" }
$compileArguments += @((Join-Path $PSScriptRoot 'Program.cs'),(Join-Path $PSScriptRoot 'SecurityPolicy.cs'),(Join-Path $PSScriptRoot 'ExportWriter.cs'),(Join-Path $PSScriptRoot 'AssemblyInfo.cs'))
& $compiler @compileArguments
$compileExitCode = $LASTEXITCODE
Remove-Item -LiteralPath $archivePath -Force
if ($compileExitCode -ne 0) { throw 'Windows compilation failed.' }
Get-FileHash -LiteralPath $OutputPath -Algorithm SHA256 | Select-Object Path,Hash
