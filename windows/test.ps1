param([string]$TestRoot)
$ErrorActionPreference = 'Stop'
if (-not $TestRoot) { $TestRoot = Join-Path (Split-Path $PSScriptRoot -Parent) 'windows-test' }
$TestRoot = [IO.Path]::GetFullPath($TestRoot)
$binaryRoot = Join-Path $TestRoot 'binaries'
New-Item -ItemType Directory -Force -Path $binaryRoot | Out-Null
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
function Compile-Test([string[]]$CompilerArguments) {
    & $compiler @CompilerArguments
    if ($LASTEXITCODE -ne 0) { throw 'Windows test compilation failed.' }
}
function Run-Test([string]$Executable, [string[]]$TestArguments) {
    & $Executable @TestArguments
    if ($LASTEXITCODE -ne 0) { throw 'Windows test failed.' }
}
Compile-Test @('/nologo','/target:exe','/platform:x64','/optimize+',('/out:' + (Join-Path $binaryRoot 'PolicyTests.exe')),(Join-Path $PSScriptRoot 'PolicyTests.cs'),(Join-Path $PSScriptRoot 'SecurityPolicy.cs'))
Run-Test (Join-Path $binaryRoot 'PolicyTests.exe') @()
Compile-Test @('/nologo','/target:exe','/platform:x64','/optimize+','/r:System.Drawing.dll','/r:System.Windows.Forms.dll',('/out:' + (Join-Path $binaryRoot 'FocusTests.exe')),(Join-Path $PSScriptRoot 'FocusTests.cs'),(Join-Path $PSScriptRoot 'SecurityPolicy.cs'))
Run-Test (Join-Path $binaryRoot 'FocusTests.exe') @()
Compile-Test @('/nologo','/target:exe','/platform:x64','/optimize+',('/out:' + (Join-Path $binaryRoot 'ExportTests.exe')),(Join-Path $PSScriptRoot 'ExportTests.cs'),(Join-Path $PSScriptRoot 'ExportWriter.cs'))
Run-Test (Join-Path $binaryRoot 'ExportTests.exe') @((Join-Path $TestRoot 'exports'))

Add-Type -AssemblyName System.IO.Compression
$fixturePath = Join-Path $binaryRoot 'fixture-web.zip'
$fixtureFile = [IO.File]::Open($fixturePath, [IO.FileMode]::Create)
$fixtureArchive = [IO.Compression.ZipArchive]::new($fixtureFile, [IO.Compression.ZipArchiveMode]::Create)
try {
    $fixtureEntry = $fixtureArchive.CreateEntry('index.html')
    $fixtureStream = $fixtureEntry.Open()
    try { $fixtureBytes = [Text.Encoding]::UTF8.GetBytes('<html></html>'); $fixtureStream.Write($fixtureBytes,0,$fixtureBytes.Length) }
    finally { $fixtureStream.Dispose() }
} finally { $fixtureArchive.Dispose(); $fixtureFile.Dispose() }
$vendorRoot = Join-Path $PSScriptRoot 'vendor'
$clipboardArguments = @('/nologo','/target:exe','/platform:x64','/optimize+','/main:ClipboardFailureTests',('/out:' + (Join-Path $binaryRoot 'ClipboardFailureTests.exe')),'/r:System.dll','/r:System.Core.dll','/r:System.Drawing.dll','/r:System.Windows.Forms.dll','/r:System.Web.Extensions.dll','/r:System.IO.Compression.dll',("/r:$(Join-Path $vendorRoot 'Microsoft.Web.WebView2.Core.dll')"),("/r:$(Join-Path $vendorRoot 'Microsoft.Web.WebView2.WinForms.dll')"),("/resource:$fixturePath,web.zip"),("/resource:$(Join-Path $vendorRoot 'app.ico'),native.app.ico"))
$clipboardArguments += @((Join-Path $PSScriptRoot 'ClipboardFailureTests.cs'),(Join-Path $PSScriptRoot 'Program.cs'),(Join-Path $PSScriptRoot 'SecurityPolicy.cs'),(Join-Path $PSScriptRoot 'ExportWriter.cs'))
Compile-Test $clipboardArguments
Run-Test (Join-Path $binaryRoot 'ClipboardFailureTests.exe') @($vendorRoot)
& node (Join-Path $PSScriptRoot 'bridge-tests.cjs')
if ($LASTEXITCODE -ne 0) { throw 'Desktop bridge tests failed.' }
