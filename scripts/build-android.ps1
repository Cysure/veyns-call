# Builds the Palmwire Android app with the Rust engine. Run it in a normal terminal
# (Gradle needs one):  powershell -File scripts\build-android.ps1
# Output: build\test-installers\Palmwire-<version>-test.apk. It does not touch
# site\download, so the live APK stays as it is until the new one is tested.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$android = Join-Path $root 'android'

# Trust anchor: pinned from this repo's .env, exactly as the laptop app is.
$keys = 'VEYNS_ISSUER', 'VEYNS_CLIENT_ID', 'VEYNS_TOKEN_ALG', 'VEYNS_CALL_RELAY'
$env_ = @{}
foreach ($line in Get-Content (Join-Path $root '.env')) {
  if ($line -match '^\s*([A-Z_]+)\s*=\s*(.*?)\s*$') { $env_[$Matches[1]] = $Matches[2].Trim('"') }
}
foreach ($k in $keys) { if (-not $env_[$k]) { throw "Set $k in .env before building." } }

# The NDK comes from the Android SDK named in android\local.properties.
$sdk = [string](@(Get-Content (Join-Path $android 'local.properties')) -match '^sdk\.dir=' -replace '^sdk\.dir=', '' -replace '\\:', ':' -replace '\\\\', '\')
$ndkVersion = [string](@(Get-Content (Join-Path $android 'app\build.gradle')) -match "ndkVersion" -replace ".*'(.*)'.*", '$1')
$env:ANDROID_NDK_HOME = Join-Path $sdk "ndk\$ndkVersion"
if (-not (Test-Path $env:ANDROID_NDK_HOME)) { throw "NDK $ndkVersion not found at $env:ANDROID_NDK_HOME" }

# 1. The engine, as libpalmwire.so for arm64 phones.
rustup target add aarch64-linux-android | Out-Null
if (-not (Get-Command cargo-ndk -ErrorAction SilentlyContinue)) { cargo install cargo-ndk --locked }
$jniLibs = Join-Path $android 'app\src\main\jniLibs'
Remove-Item -Recurse -Force $jniLibs -ErrorAction SilentlyContinue
Push-Location (Join-Path $android 'engine')
try {
  cargo ndk -t arm64-v8a -P 26 -o $jniLibs build --release
  if ($LASTEXITCODE -ne 0) { throw 'engine build failed' }
} finally { Pop-Location }
# cargo-ndk copies every library the build made; the app needs only the engine.
Get-ChildItem (Join-Path $jniLibs 'arm64-v8a') | Where-Object { $_.Name -ne 'libpalmwire.so' } | Remove-Item -Force

# 2. The page and settings the engine serves, unpacked by the app on first start.
$stage = Join-Path $root 'build\android-engine'
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $stage | Out-Null
Copy-Item -Recurse (Join-Path $root 'public') (Join-Path $stage 'public')
($keys | ForEach-Object { "$_=$($env_[$_])" }) -join "`n" | Set-Content -NoNewline -Encoding ascii (Join-Path $stage '.env')
$assets = Join-Path $android 'app\src\main\assets'
New-Item -ItemType Directory -Force $assets | Out-Null
Remove-Item -Force (Join-Path $assets 'nodejs-project.zip'), (Join-Path $assets 'engine.zip') -ErrorAction SilentlyContinue
& "$env:SystemRoot\System32\tar.exe" -a -c -f (Join-Path $assets 'engine.zip') -C $stage public .env
if ($LASTEXITCODE -ne 0) { throw 'could not pack the page' }

# 3. Signing key: made once, kept out of git. Losing it means people must reinstall to update.
$ksDir = Join-Path $android 'keystore'
$ks = Join-Path $ksDir 'palmwire.jks'
$passFile = Join-Path $ksDir 'password.txt'
if (-not (Test-Path $ks)) {
  New-Item -ItemType Directory -Force $ksDir | Out-Null
  $bytes = New-Object byte[] 18; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
  $pass = [Convert]::ToBase64String($bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=')
  Set-Content -NoNewline -Encoding ascii $passFile $pass
  keytool -genkeypair -keystore $ks -alias palmwire -keyalg RSA -keysize 3072 -validity 10000 -storepass $pass -keypass $pass -dname 'CN=Palmwire'
}
$env:PALMWIRE_KS_PASS = (Get-Content $passFile -Raw).Trim()

# 4. The APK.
Push-Location $android
try {
  & .\gradlew.bat assembleRelease --no-daemon -q
  if ($LASTEXITCODE -ne 0) { throw 'Gradle build failed' }
} finally { Pop-Location; Remove-Item Env:PALMWIRE_KS_PASS }

$version = [string](@(Get-Content (Join-Path $android 'app\build.gradle')) -match "versionName" -replace ".*'(.*)'.*", '$1')
$outDir = Join-Path $root 'build\test-installers'
New-Item -ItemType Directory -Force $outDir | Out-Null
$out = Join-Path $outDir "Palmwire-$version-test.apk"
Copy-Item -Force (Join-Path $android 'app\build\outputs\apk\release\app-release.apk') $out
'{0}  {1:N1} MB' -f $out, ((Get-Item $out).Length / 1MB)
