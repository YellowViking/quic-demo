# Tray icon for the Hysteria client: green when the proxy runs, grey when not.
# Right-click for the menu, double-click to start or stop.
# Starting this script also starts the proxy.
Add-Type -AssemblyName System.Windows.Forms, System.Drawing

$mutex = New-Object System.Threading.Mutex($false, 'HysteriaTrayIcon')
if (-not $mutex.WaitOne(0)) { exit }   # a tray icon is already running

$dir = $PSScriptRoot

function New-TrayIcon([System.Drawing.Color]$color) {
    $bmp = New-Object System.Drawing.Bitmap 32, 32
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.TextRenderingHint = 'AntiAlias'
    $g.Clear([System.Drawing.Color]::Transparent)
    $brush = New-Object System.Drawing.SolidBrush $color
    $g.FillEllipse($brush, 1, 1, 30, 30)
    $font = New-Object System.Drawing.Font('Segoe UI', 20, [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
    $fmt = New-Object System.Drawing.StringFormat
    $fmt.Alignment = 'Center'; $fmt.LineAlignment = 'Center'
    $g.DrawString('H', $font, [System.Drawing.Brushes]::White, (New-Object System.Drawing.RectangleF 0, 1, 32, 32), $fmt)
    $g.Dispose()
    [System.Drawing.Icon]::FromHandle($bmp.GetHicon())
}

function Test-Proxy { [bool](Get-Process hysteria -ErrorAction SilentlyContinue) }

function Start-Proxy {
    if (Test-Proxy) { return }
    # conhost --headless runs the console program with no window.
    Start-Process conhost.exe -WorkingDirectory $dir -ArgumentList '--headless', "`"$dir\hysteria.exe`"", 'client', '-c', "`"$dir\client.yaml`""
}

function Stop-Proxy { Get-Process hysteria -ErrorAction SilentlyContinue | Stop-Process -Force }

try {
    $iconOn = New-TrayIcon ([System.Drawing.Color]::FromArgb(22, 160, 90))
    $iconOff = New-TrayIcon ([System.Drawing.Color]::FromArgb(130, 130, 130))

    $tray = New-Object System.Windows.Forms.NotifyIcon
    $menu = New-Object System.Windows.Forms.ContextMenuStrip
    $statusItem = $menu.Items.Add('')
    $statusItem.Enabled = $false
    [void]$menu.Items.Add('-')
    $toggleItem = $menu.Items.Add('')
    $chromeItem = $menu.Items.Add('Open Chrome through the proxy')
    [void]$menu.Items.Add('-')
    $exitItem = $menu.Items.Add('Exit (also stops the proxy)')
    $tray.ContextMenuStrip = $menu

    $script:lastState = $null
    function Update-State {
        $on = Test-Proxy
        if ($on -eq $script:lastState) { return }
        $script:lastState = $on
        if ($on) {
            $tray.Icon = $iconOn
            $tray.Text = 'Hysteria proxy: running (socks5 127.0.0.1:1080)'
            $statusItem.Text = 'Running on socks5://127.0.0.1:1080'
            $toggleItem.Text = 'Stop proxy'
        } else {
            $tray.Icon = $iconOff
            $tray.Text = 'Hysteria proxy: stopped'
            $statusItem.Text = 'Stopped'
            $toggleItem.Text = 'Start proxy'
        }
    }

    $toggle = {
        if (Test-Proxy) { Stop-Proxy } else { Start-Proxy }
        Start-Sleep -Milliseconds 800
        Update-State
    }
    $toggleItem.add_Click($toggle)
    $tray.add_DoubleClick($toggle)

    $chromeItem.add_Click({
        $chrome = @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
                    "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
                    "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
        if (-not $chrome) { $tray.ShowBalloonTip(3000, 'Hysteria', 'Chrome was not found.', 'Warning'); return }
        Start-Proxy
        # A separate profile folder, so this window uses the proxy even while
        # your normal Chrome is open.
        Start-Process $chrome -ArgumentList '--proxy-server=socks5://127.0.0.1:1080', "--user-data-dir=`"$env:LOCALAPPDATA\hysteria-chrome-profile`"", 'https://www.cloudflare.com/cdn-cgi/trace'
    })

    $exitItem.add_Click({
        Stop-Proxy
        $tray.Visible = $false
        [System.Windows.Forms.Application]::Exit()
    })

    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 2000
    $timer.add_Tick({ Update-State })

    Start-Proxy
    Start-Sleep -Milliseconds 800
    Update-State
    $tray.Visible = $true
    $timer.Start()
    [System.Windows.Forms.Application]::Run()
} catch {
    "$(Get-Date -Format s)  $($_ | Out-String)" | Add-Content -Path "$dir\tray-error.log"
} finally {
    if ($tray) { $tray.Visible = $false; $tray.Dispose() }
    $mutex.ReleaseMutex()
}
