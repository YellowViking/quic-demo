# Runs test.js against hysteria2-protocol.js in a headless Chrome or Edge.
# Browsers refuse to load ES modules from file://, so this inlines both files
# into one temporary page with the "export" keywords removed.

$dir = $PSScriptRoot
$candidates = @(
    "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
    "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
    "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe",
    "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
    "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe"
)
$browser = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $browser) { Write-Output "No Chrome or Edge found."; exit 2 }

$lib = (Get-Content "$dir\hysteria2-protocol.js" -Raw -Encoding UTF8) -replace '(?m)^export ', ''
$test = Get-Content "$dir\test.js" -Raw -Encoding UTF8
$html = "<!doctype html><meta charset=`"utf-8`"><pre id=`"out`">tests did not run</pre><script>`n$lib`n$test`n</script>"

$page = Join-Path $env:TEMP "hy2-test.html"
[IO.File]::WriteAllText($page, $html, (New-Object Text.UTF8Encoding($false)))
$profileDir = Join-Path $env:TEMP "hy2-test-profile"
$url = "file:///" + ($page -replace '\\', '/')

$dom = & $browser --headless=new --disable-gpu --no-first-run "--user-data-dir=$profileDir" --virtual-time-budget=5000 --dump-dom $url | Out-String
if ($dom -match '(?s)<pre id="out">(.*?)</pre>') {
    $result = [System.Net.WebUtility]::HtmlDecode($Matches[1])
    Write-Output "Browser: $browser"
    Write-Output $result
    if ($result -match 'ALL PASSED') { exit 0 } else { exit 1 }
}
Write-Output "Could not read test output. Raw page:"
Write-Output $dom
exit 2
