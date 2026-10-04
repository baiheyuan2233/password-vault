$ErrorActionPreference = 'Stop'
foreach ($name in @('VAULT_KEYSTORE_PATH','VAULT_STORE_PASSWORD','VAULT_KEY_PASSWORD','VAULT_KEY_ALIAS')) {
    if (-not [Environment]::GetEnvironmentVariable($name)) { throw "Please set the private signing environment variable $name" }
}
Push-Location $PSScriptRoot
try {
    if (Test-Path -LiteralPath '.\gradlew.bat') { & '.\gradlew.bat' assembleRelease --no-daemon }
    else { & gradle assembleRelease --no-daemon }
    if ($LASTEXITCODE -ne 0) { throw 'Android build failed' }
} finally { Pop-Location }
