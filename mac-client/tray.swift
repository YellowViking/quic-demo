// Menu bar icon for the Hysteria client on macOS.
// Shows a green "H" while the proxy runs and a grey one when it is stopped.
// The proxy itself is a launchd agent (org.hysteria.client); this only
// starts, stops and watches it.
//
// Build: swiftc -swift-version 5 -O -o HysteriaTray tray.swift

import AppKit

let agentTarget = "gui/\(getuid())/org.hysteria.client"

@discardableResult
func run(_ path: String, _ args: [String]) -> Int32 {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: path)
    process.arguments = args
    process.standardOutput = FileHandle.nullDevice
    process.standardError = FileHandle.nullDevice
    do { try process.run() } catch { return -1 }
    process.waitUntilExit()
    return process.terminationStatus
}

func proxyRunning() -> Bool {
    run("/usr/bin/pgrep", ["-x", "hysteria"]) == 0
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    private let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    private let statusLine = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    private let toggleItem = NSMenuItem(title: "", action: #selector(AppDelegate.toggle), keyEquivalent: "")
    private var timer: Timer?

    func applicationDidFinishLaunching(_ notification: Notification) {
        let menu = NSMenu()
        statusLine.isEnabled = false
        menu.addItem(statusLine)
        menu.addItem(NSMenuItem.separator())

        toggleItem.target = self
        menu.addItem(toggleItem)

        let chrome = NSMenuItem(title: "Open Chrome through the proxy", action: #selector(AppDelegate.openChrome), keyEquivalent: "")
        chrome.target = self
        menu.addItem(chrome)
        menu.addItem(NSMenuItem.separator())

        let quit = NSMenuItem(title: "Quit (also stops the proxy)", action: #selector(AppDelegate.quit), keyEquivalent: "q")
        quit.target = self
        menu.addItem(quit)

        statusItem.menu = menu
        refresh()

        let timer = Timer(timeInterval: 2, repeats: true) { [weak self] _ in self?.refresh() }
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
    }

    private func refresh() {
        let running = proxyRunning()
        let color = running ? NSColor.systemGreen : NSColor.secondaryLabelColor
        statusItem.button?.attributedTitle = NSAttributedString(
            string: "H",
            attributes: [.foregroundColor: color, .font: NSFont.boldSystemFont(ofSize: 14)]
        )
        statusItem.button?.toolTip = running ? "Hysteria proxy: running (socks5 127.0.0.1:1080)" : "Hysteria proxy: stopped"
        statusLine.title = running ? "Running on socks5://127.0.0.1:1080" : "Stopped"
        toggleItem.title = running ? "Stop proxy" : "Start proxy"
    }

    private func startProxy() {
        if !proxyRunning() { run("/bin/launchctl", ["kickstart", agentTarget]) }
    }

    private func stopProxy() {
        run("/bin/launchctl", ["kill", "SIGTERM", agentTarget])
    }

    @objc private func toggle() {
        if proxyRunning() { stopProxy() } else { startProxy() }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { [weak self] in self?.refresh() }
    }

    @objc private func openChrome() {
        startProxy()
        // A separate profile folder, so this window uses the proxy even while
        // the normal Chrome is open.
        let profile = NSHomeDirectory() + "/Library/Application Support/Hysteria/chrome-profile"
        run("/usr/bin/open", ["-na", "Google Chrome", "--args",
                              "--proxy-server=socks5://127.0.0.1:1080",
                              "--user-data-dir=\(profile)",
                              "https://www.cloudflare.com/cdn-cgi/trace"])
    }

    @objc private func quit() {
        stopProxy()
        NSApplication.shared.terminate(nil)
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)   // menu bar only, no Dock icon
app.run()
