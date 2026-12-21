# Installs the Hysteria 2 client on Windows:
#   - a SOCKS5 proxy on 127.0.0.1:1080, started at login
#   - a tray icon to start and stop it, pinned next to the network icon
#   - a desktop shortcut that brings the tray icon back
# Run from this folder:  powershell -ExecutionPolicy Bypass -File install.ps1
# Safe to re-run; it keeps an existing client.yaml.

$ErrorActionPreference = 'Stop'
$dir = "$env:USERPROFILE\hysteria"
New-Item -ItemType Directory -Force $dir | Out-Null

Write-Output '== download'
$base = 'https://github.com/apernet/hysteria/releases/latest/download'
$tmp = Join-Path $env:TEMP 'hysteria-download.exe'
curl.exe -fsSL -o $tmp "$base/hysteria-windows-amd64.exe"
if ($LASTEXITCODE -ne 0) { throw 'download failed' }
$hashes = curl.exe -fsSL "$base/hashes.txt"
$want = (($hashes | Where-Object { $_ -match '[ /*]hysteria-windows-amd64\.exe$' } | Select-Object -First 1) -split '\s+')[0]
$got = (Get-FileHash $tmp -Algorithm SHA256).Hash.ToLower()
if (-not $want -or $want -ne $got) { throw "checksum mismatch: expected '$want', got '$got'" }
Write-Output "sha256 verified: $got"

# Stop a running copy before replacing the binary.
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*tray.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
Get-Process hysteria -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Seconds 1
Move-Item -Force $tmp "$dir\hysteria.exe"
Copy-Item -Force "$PSScriptRoot\tray.ps1" "$dir\tray.ps1"

Write-Output '== config'
if (Test-Path "$dir\client.yaml") {
    Write-Output 'keeping existing client.yaml'
} else {
    $secure = Read-Host -AsSecureString 'Paste your hysteria2:// link (hidden)'
    $uri = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
    if ($uri -notmatch '^hysteria2://.+@') { throw 'That does not look like a hysteria2:// link.' }
    $yaml = @"
# Hysteria 2 client: local SOCKS5 proxy on 127.0.0.1:1080
server: $uri

# Connect on first use, so starting at login works before the network is up.
lazy: true

socks5:
  listen: 127.0.0.1:1080
"@
    [IO.File]::WriteAllText("$dir\client.yaml", $yaml, (New-Object Text.UTF8Encoding($false)))
}

Write-Output '== shortcuts'
$shell = New-Object -ComObject WScript.Shell
$conhost = "$env:SystemRoot\System32\conhost.exe"
# conhost --headless runs PowerShell with no console window.
$arguments = "--headless powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$dir\tray.ps1`""
$startup = Join-Path ([Environment]::GetFolderPath('Startup')) 'Hysteria proxy.lnk'
$desktop = Join-Path ([Environment]::GetFolderPath('Desktop')) 'Hysteria proxy.lnk'
foreach ($path in $startup, $desktop) {
    $link = $shell.CreateShortcut($path)
    $link.TargetPath = $conhost
    $link.Arguments = $arguments
    $link.WorkingDirectory = $dir
    $link.IconLocation = "$env:SystemRoot\System32\shell32.dll,13"
    $link.Description = 'Hysteria proxy tray icon (SOCKS5 on 127.0.0.1:1080)'
    $link.Save()
}

Write-Output '== start'
Invoke-Item $startup
Start-Sleep -Seconds 5

# Windows hides new tray icons in the overflow. Mark ours as shown, then
# restart it so the taskbar picks the setting up.
$promoted = $false
Get-ChildItem 'HKCU:\Control Panel\NotifyIconSettings' -ErrorAction SilentlyContinue | ForEach-Object {
    $props = Get-ItemProperty $_.PSPath
    if ($props.InitialTooltip -like 'Hysteria proxy*' -and $props.IsPromoted -ne 1) {
        Set-ItemProperty $_.PSPath -Name IsPromoted -Value 1 -Type DWord
        $promoted = $true
    }
}
if ($promoted) {
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*tray.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
    Start-Sleep -Seconds 2
    Invoke-Item $startup
    Start-Sleep -Seconds 5
}

Write-Output '== test'
$ip = curl.exe -s --max-time 15 --socks5-hostname 127.0.0.1:1080 https://www.cloudflare.com/cdn-cgi/trace | Select-String -Pattern '^ip='
if ($ip) { Write-Output "OK: traffic through socks5://127.0.0.1:1080 exits from $ip" }
else { Write-Output 'No reply through the proxy. Run hysteria.exe client -c client.yaml in a terminal to see why.' }
