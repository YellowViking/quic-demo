# QUIC from the wire up

An explainer of QUIC and HTTP/3 with real packets, plus a Hysteria 2 proxy
setup (server and desktop clients) that grew out of it.

## What is here

| Path | What it is |
|---|---|
| `how-quic-works.html` | Illustrated explainer: handshake, streams, packet layout, HTTP/3, DNS over QUIC, and a real packet-by-packet exchange with www.cloudflare.com. Open it in a browser. |
| `raw-quic/` | A Rust program that speaks QUIC v1 and HTTP/3 over a plain UDP socket, building and decrypting every packet itself. Source of the real packets in the explainer. |
| `src/` | Rust samples on the `quinn` library: an echo client and server, and a DNS over QUIC client. |
| `hysteria-js/` | The Hysteria 2 wire protocol (message layer only) as a JavaScript module, with tests. |
| `deploy/` | Scripts that install a Hysteria 2 server on UDP 443 next to an existing web server on TCP 443. |
| `windows-client/` | Hysteria client for Windows: SOCKS5 on `127.0.0.1:1080`, autostart, tray icon. |
| `mac-client/` | The same for macOS: launchd agent and menu bar icon. |

## Raw QUIC client

```
cd raw-quic
cargo run -- www.cloudflare.com /
```

It prints every packet in both directions. It does not verify the server
certificate and never retransmits, so it is for learning only.

## Proxy server

The server must already have a TLS certificate for its hostname.

```
cd deploy
cp config.env.example config.env    # then edit it
bash run-remote.sh inspect.sh       # read-only look at the server
bash run-remote.sh deploy.sh        # install and start
bash run-remote.sh install-passwd-tool.sh
bash test-from-wsl.sh               # end-to-end test, TCP and UDP
```

The client link, which contains the password, stays on the server:

```
ssh root@your-server cat /etc/hysteria/client-uri.txt
```

Change the password with `ssh -t root@your-server hysteria-passwd`.

## Clients

Both installers ask for the `hysteria2://` link and keep it in a local
`client.yaml`.

- Windows: `powershell -ExecutionPolicy Bypass -File windows-client\install.ps1`
- macOS: `bash mac-client/install.sh` (the menu bar icon needs the Xcode
  command line tools; the proxy works without them)

Then point a browser at `socks5://127.0.0.1:1080`.

## What has been tested

- Tested: the raw QUIC client against www.cloudflare.com; the server scripts on
  Debian 11; the Windows client on Windows 11; the JavaScript module's tests.
- Not tested: the macOS client (written without access to a Mac), the
  Windows installer as one script (its steps were run individually), and the
  `quinn` samples in `src/` (never compiled).
