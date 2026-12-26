# Creates .env with random secrets. Never overwrites an existing file.
$ErrorActionPreference = 'Stop'
$path = Join-Path $PSScriptRoot '.env'
if (Test-Path $path) { throw "$path already exists" }
function New-RandomHex([int] $Length) {
    $bytes = New-Object byte[] $Length
    $generator = [Security.Cryptography.RandomNumberGenerator]::Create()
    $generator.GetBytes($bytes)
    $generator.Dispose()
    -join ($bytes | ForEach-Object { $_.ToString('x2') })
}
$code = New-RandomHex 12
$text = "POSTGRES_PASSWORD=$(New-RandomHex 32)`nCYPHRNEX_REGISTRATION_CODE=$code`n"
[IO.File]::WriteAllText($path, $text)
Write-Output "Created deploy/docker/.env. Registration code: $code"
