$ErrorActionPreference="Stop"
$sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { Join-Path $env:LOCALAPPDATA 'Android\Sdk' }
Set-Location -LiteralPath $PSScriptRoot
New-Item -ItemType Directory -Force classes | Out-Null
$api="$sdk\platforms\android-35\android.jar"
$bin="$sdk\build-tools\36.1.0"
javac --release 8 -Xlint:-options -cp $api -d classes IpsecCheck.java AndroidEspChannel.java
if ($LASTEXITCODE -ne 0) { throw "Android test build failed" }
jar cf lab-classes.jar -C classes .
if ($LASTEXITCODE -ne 0) { throw "Android test build failed" }
java -cp "$bin\lib\d8.jar" com.android.tools.r8.D8 --min-api 31 --lib $api --output . lab-classes.jar
if ($LASTEXITCODE -ne 0) { throw "Android test build failed" }
& "$bin\aapt2.exe" link -o lab-raw.apk -I $api --manifest AndroidManifest.xml
if ($LASTEXITCODE -ne 0) { throw "Android test build failed" }
jar uf lab-raw.apk classes.dex
if ($LASTEXITCODE -ne 0) { throw "Android test build failed" }
& "$bin\zipalign.exe" -f 4 lab-raw.apk lab-aligned.apk
if ($LASTEXITCODE -ne 0) { throw "Android test build failed" }
$env:LAB_PASSWORD=[guid]::NewGuid().ToString("N")
$ks=Join-Path $PWD "one-time-$([guid]::NewGuid().ToString('N')).p12"
try {
 keytool -genkeypair -alias lab -keyalg RSA -keysize 2048 -validity 1 -keystore $ks -storepass:env LAB_PASSWORD -dname "CN=Local test"
if ($LASTEXITCODE -ne 0) { throw "Android test build failed" }
 & "$bin\apksigner.bat" sign --ks $ks --ks-pass env:LAB_PASSWORD --out lab.apk lab-aligned.apk
if ($LASTEXITCODE -ne 0) { throw "Android test build failed" }
 & "$bin\apksigner.bat" verify --verbose lab.apk
if ($LASTEXITCODE -ne 0) { throw "Android test build failed" }
} finally {if(Test-Path -LiteralPath $ks){Remove-Item -LiteralPath $ks};Remove-Item Env:LAB_PASSWORD}
