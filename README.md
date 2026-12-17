# Sure Browser

Sure Browser is a private, low-memory browser for Windows that only opens sites hosted on its volunteer-hosted, encrypted DNS network. Users can claim a free domain, choose a top-level domain (TLD) from a drop-down list (`.com`, `.net`, `.site`, `.sure`, `.xyz`, `.cc`, `.you`), pick files from their PC, and share the site from their own computer.

Sure Browser does **not** open normal websites that work in Edge or Chrome, and it has **no web search**. All outside HTTP and HTTPS access is blocked. If you enter an address that is not a valid URL, has no Sure record, or is not hosted on Sure DNS, the browser shows **Cannot find records for the URL**.

It is **not** built with Electron. The browser shell is a native C# / .NET 9 WPF app, and web pages render in the Microsoft Edge WebView2 engine that is already part of Windows.

- Repository: <https://github.com/gl1t4h/SureBrowser>
- Release installer: see the [latest release](https://github.com/gl1t4h/SureBrowser/releases/latest) (`SureBrowser-1.2.0-x64.msi` + `SHA256SUMS.txt`)

## Features

- **Edge-style browser UI**: tabs, address bar for Sure site URLs (no search), back / forward / reload / home, favorites bar, downloads, history, menu, light and dark themes, window controls, and keyboard shortcuts (Ctrl+T, Ctrl+W, Ctrl+Shift+T, Ctrl+L, Ctrl+R, F5, Ctrl+D, Ctrl+H, Ctrl+J, Ctrl+Tab, zoom, Alt+Left/Right).
- **Closed Sure network**: the browser can open only sites claimed and hosted through **Site Hosting** (`sure://hosting`). Requests to any other host fail: WebView2 is forced through the local proxy, has host resolution disabled, and the proxy has no path to the normal web. Plain HTTP to outside hosts is answered with the "Cannot find records for the URL" page, and HTTPS `CONNECT` tunnels are always refused.
- **Low memory use**:
  - Native WPF shell: built-in pages (New tab, Site Hosting, Settings, History, Favorites, Downloads, Performance) are drawn by the app, not by web pages.
  - Lazy tabs: a new tab uses no page engine until you open a web page.
  - One shared WebView2 environment with `--process-per-site`, a renderer limit of 4, a 384 MB JavaScript heap cap per page, and small disk/media caches.
  - Hidden tabs pause with `TrySuspendAsync()`. Inactive tabs sleep and release page memory after 5 minutes (Maximum) or 30 minutes (Balanced); Memory Saver can be turned off.
  - Restored tabs from the last session stay asleep until selected.
  - No background service runs after the browser closes.
- **Private session**: every web page runs in a fresh WebView2 InPrivate profile, which is deleted when the app closes.
- **Encrypted local data**: settings, history, favorites, download list, open tabs, identity keys, the Sure DNS registry copy, and hosting configuration are stored in `%LocalAppData%\SureBrowser\data` and locked with Windows DPAPI for your Windows account. WebView2 profile data stays in a temporary folder and is removed on exit.
- **No IP addresses shown**: the UI shows counts only. No IP addresses are shown in the app or in logs. The one exception in signed routes: when your own volunteer relay carries a hosted site, its reachable address is published as that relay's gateway address so visitors can connect to it.
- **Volunteer DNS network (opt-out)**:
  - Every open browser helps run the network by default. You can turn it off at any time in Settings. With volunteering off, the browser still connects as a client so you can browse Sure sites, sign in, and sync accounts, but this PC does not answer lookups, relay traffic, carry host tunnels, or publish hosted sites.
  - Each node runs a mutual-TLS (TLS 1.3 / 1.2 with self-signed node certificates; Node ID = certificate fingerprint) listener on port 43811 or the next free port.
  - Peers are found through a public BitTorrent DHT swarm (only a random DHT ID and the peer port are announced), LAN UDP broadcast, and best-effort UPnP port mapping.
  - DNS lookups and site fetches use ECDH P-256 + AES-256-GCM ECIES onion routing (up to 3 hops). Relays and gateways cannot read the request or see the visitor's IP address in the payload.
- **Accounts (first-run prompt, menu → Account, or `sure://account`)**:
  - When you first open the browser, it asks you to create an account with a username and password, sign in, or continue as a guest. Guests can browse Sure sites, but they cannot claim or host domains.
  - Accounts are stored on Sure relays with no plaintext username or password: the relay record holds only a SHA-256 username lookup hash, a PBKDF2-HMAC-SHA512 verifier (600,000 iterations, random 16-byte salt), private account keys wrapped with AES-256-GCM using a password-derived key, and a username/password copy sealed to the embedded admin ECIES P-256 public key. The local session and keys are stored with Windows DPAPI.
  - Signing in on another PC uses your username and password and restores the same account owner key, so domains claimed by the account stay yours across devices.
  - Banned accounts cannot sign in, claim domains, or host sites. Temporary bans expire on their end time. A signed-in banned account sees its ban status on the Account page and in Site Hosting.
- **Site Hosting (menu → Site Hosting)**:
  - You need an account to claim a domain: type a name, pick a TLD from the drop-down (`.com`, `.net`, `.site`, `.sure`, `.xyz`, `.cc`, `.you`), then **Check name** and **Claim domain**.
  - Claims are signed hash-chain records owned by your ECDSA P-256 owner key. Concurrent first claims converge to the lower record hash on every node.
  - Choose a website folder from your PC for static HTML/CSS/JS, or enter an optional start command (for example `npm start` or `node server.js`). `PORT`, `SURE_SITE_PORT`, and `HOST` are set for the command; the app waits for the port to open.
  - When Volunteer DNS is on, your PC publishes your site through your own volunteer relay right away, even when no other relay is online. It also opens up to two extra encrypted tunnels to other volunteer gateway relays for redundancy. Site requests and responses are sealed end-to-end (ECDH + AES-GCM) and fetched by the host from its local static server or local app port only.
  - Local preview works even before a relay connects. Relays/gateways never see your IP in domain records, and visitors do not see each other. Your published relay route includes the address peers use to reach your node so other people can open your site.
- **Updates**: checks the official GitHub release page for a newer MSI (automatically at most every 6 hours, or manually in Settings), downloads it, verifies its SHA-256 against `SHA256SUMS.txt`, closes, and starts `msiexec /i ... /passive /norestart`.

## Install

1. Download `SureBrowser-1.2.0-x64.msi` from the [latest release](https://github.com/gl1t4h/SureBrowser/releases/latest).
2. Run the MSI. It installs for the current user only, so it does not need administrator rights. Files go to `%LocalAppData%\Programs\SureBrowser`, with Start Menu and Desktop shortcuts.
3. Sure Browser uses the Microsoft Edge WebView2 Runtime. It is already installed on current Windows 10 and Windows 11 PCs. If it is missing, install the Evergreen WebView2 Runtime from Microsoft.

The self-contained build includes the .NET runtime, so you do not need to install .NET separately.

## Opening Sure sites

Sure Browser accepts only addresses under the Sure DNS TLDs (`.sure`, `.com`, `.net`, `.site`, `.xyz`, `.cc`, `.you`). Anything else is rejected with **Cannot find records for the URL**. There is no search: words in the address bar are not sent to a search engine.

- Type a Sure site address, for example `name.sure`, `http://name.sure`, `studio.xyz`, or `http://studio.xyz`. `https://` links for Sure names are rewritten to `http://` inside the encrypted overlay.
- `.sure` names always resolve through Sure DNS. Names under `.com`, `.net`, `.site`, `.xyz`, `.cc`, and `.you` open only when a matching signed Sure record exists. The local proxy checks the local registry, then makes one short Sure network lookup (results are cached in memory).
- If the name is not claimed, or the URL is not valid, the browser shows **Cannot find records for the URL**. To make a site, open the menu, choose **Site Hosting**, claim a domain, pick your files (and optional start command), and start hosting.
- Sites under non-`.sure` TLDs hosted on another PC can be opened by typing the `http://` address (for example `http://studio.xyz`). HTTPS is not available for Sure-hosted sites because there is no public certificate authority for the overlay.
- Normal websites (for example `example.com` or `wikipedia.org`) do not open, even if a real site exists at that name. Sure Browser never connects to them.

## Privacy and security model

- **Encryption in transit**: peer links use TLS with mutual certificate authentication; onion layers and site request/response payloads use ECIES with ephemeral ECDH P-256 keys and AES-256-GCM. Domain records are hashed and signed with ECDSA P-256.
- **Encryption at rest**: all user data files use Windows DPAPI with app entropy and the current Windows user scope. A different user or PC cannot read them.
- **Accounts and moderation**: account records and admin-signed moderation records replicate through relays. The encrypted account record stores no plaintext username or password: relays see a hashed username lookup key, a slow PBKDF2-SHA512 verifier, password-wrapped account keys (AES-256-GCM), and a copy sealed to the admin public key. Telemetry and analytics are never collected. History and favorites never leave your PC. Registry sync shares signed public domain records and site routes (gateway host/port, public keys, tunnel IDs) — never your files. When your own volunteer relay carries your site, its reachable address is in that route so visitors can connect; other gateways carry traffic without your IP in the record.
- **Local admin panel**: the private admin website runs only on `127.0.0.1`, uses a DPAPI-protected admin private key stored in `Admin/admin-keys.dat` (never commit it), and can view accounts (decrypting usernames/passwords locally), permanently or temporarily ban accounts, unban accounts, view claimed domains, revoke a claimed domain so it becomes available again, and ban a domain permanently. Admin actions are ECDSA P-256 signed and verified against the embedded public key by relays and browsers. A revoked domain is replaced by a new chain whose root carries the admin-signed revocation proof; a domain ban blocks resolution and claims forever.
- **Network exposure**: while volunteering, your node accepts encrypted peer connections on its listener port (and may request a UPnP mapping for it). Peer and exit-node operators can see that a connection comes from your IP address at the network layer, as with any peer-to-peer network. Onion routing hides which visitor asked for which site from individual hops when enough independent peers are online. Use a VPN if you need to hide your IP from peers.

### Honest limits

- Sure DNS is a separate encrypted overlay, not the public ICANN DNS. Normal apps and browsers cannot open `.sure` names. Sure Browser does not open normal websites and has no web search.
- Names under common TLDs (`.com`, `.net`, etc.) open on Sure only when a matching signed Sure record exists; otherwise Sure Browser shows "Cannot find records for the URL". Sure claims are first-come-first-served and do not give you ownership of the real-world domain. A malicious local network peer could try to claim a name before you; records with the lower hash win on conflicts.
- `.sure` HTTPS is not supported; Sure pages use `http://` inside the encrypted overlay tunnel. The `http://` URL means the local browser-to-proxy hop and the page itself have no TLS certificate, but the data between browser and host is still encrypted end-to-end by the overlay.
- Peer discovery is best effort. When your own Volunteer DNS option is on, your site publishes through your own relay, so visitors can reach it as soon as they can connect to your node. With volunteering off, sites stay in local preview until you turn it back on. More volunteers make relays and anonymity stronger.
- Sites run commands with your Windows user rights. Only start commands and folders you trust.

## Build from source

Requirements: Windows 10/11 x64, .NET 9 SDK, Node.js (only for one self-test that hosts a command site; test skips it if Node.js is not at `C:\Program Files\nodejs\node.exe`), and WiX 6 as a .NET tool for the MSI (`dotnet tool install --global wix --version 6.0.2`).

```powershell
# Build everything
dotnet build SureBrowser.sln

# Core self-tests (crypto, DPAPI, registry chains, TLD rules, 4-node network, .xyz proxy hosting, command hosting, updates, account encryption, self-relay hosting, bans, revocations, domain bans)
dotnet run --project tests/SureBrowser.SelfTest/SureBrowser.SelfTest.csproj

# UI smoke tests (first-run account prompt, blocked URLs, hosted .xyz site, dark-theme text boxes and drop-downs, update check)
dotnet run --project tests/SureBrowser.UiSmoke/SureBrowser.UiSmoke.csproj -- --blocked 40
dotnet run --project tests/SureBrowser.UiSmoke/SureBrowser.UiSmoke.csproj -- --local-tld 30
dotnet run --project tests/SureBrowser.UiSmoke/SureBrowser.UiSmoke.csproj -- --ui-check
dotnet run --project tests/SureBrowser.UiSmoke/SureBrowser.UiSmoke.csproj -- --update-check

# Publish self-contained win-x64 app and build the MSI (artifacts/SureBrowser-1.2.0-x64.msi + SHA256SUMS.txt)
powershell -ExecutionPolicy Bypass -File tools/build-release.ps1
```

The app icon is generated by `tools/make-icon.ps1` into `src/SureBrowser/Assets/sure.ico`.

## Project layout

- `src/SureBrowser.Core/`
  - `Security/` — DPAPI `SecureStore`, ECDSA/ECDH identities, ECIES.
  - `Dns/` — `Domains` (TLD rules), signed hash-chain registry, wire protocol + mutual TLS, `SureNode` (peer mesh, onion routing, resolve/fetch), `TunnelHub` (gateway + host tunnels), discovery (DHT, LAN, UPnP), error pages.
  - `Hosting/` — `SiteHostingService` (claim, static server or command process, local preview, self-relay and gateway tunnels), `LocalProxyServer` (loopback proxy for Sure DNS only; blocks all other hosts and CONNECT tunnels), static server, local client.
  - `Platform/` — accounts (`AccountCrypto`, `AccountService`), replicated `PlatformRegistry`, admin-signed moderation records, embedded admin public keys (`AdminKeys`).
  - `App/` — encrypted settings, history, favorites, downloads, `UpdateService`.
- `src/SureBrowser/` — WPF shell: `MainWindow`, `AppServices`, themes, views (`NewTabView`, `AccountView`, `AccountDialog`, `HostingView`, `SettingsView`, `PerformanceView`, `ListPageView`).
- `Admin/` — private local admin website (`startwebsite.bat`, `AdminServer.csproj`, `Program.cs`, `web/`). Private key `admin-keys.dat` and `data/` are gitignored.
- `tests/SureBrowser.SelfTest/` — core self-tests.
- `tests/SureBrowser.UiSmoke/` — real MainWindow + WebView2 smoke tests.
- `installer/SureBrowser.wxs` — per-user WiX 6 MSI definition.
- `tools/` — release build and icon scripts.

## Local admin website

1. Keep `Admin/admin-keys.dat` in the `Admin` folder. It is DPAPI-protected for your Windows user and is never committed. The matching public keys are embedded in `SureBrowser.Core/Platform/AdminKeys.cs`.
2. Run `Admin\startwebsite.bat`. It starts the local admin node on `127.0.0.1:43900` (HTTP only on loopback), connects to available Sure relays (LAN, DHT, and optional `--bootstrap host:port`), and opens `http://127.0.0.1:43900/` in your browser. If no other relay is reachable, this admin node acts as a relay so the platform still works.
3. From the page you can view all users with their usernames and passwords (decrypted locally with the admin key), permanently ban or temporarily ban an account, unban an account, view all claimed domains, revoke a claim (the claimant loses it and it becomes available again), and ban a domain forever.
4. Pass `--no-browser` to skip opening a browser, or `--port <port>` to change the local port.

## License

MIT — see [LICENSE](LICENSE).
