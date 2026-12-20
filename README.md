# ScamShield NG

ScamShield NG is a native Android network-security application project intended to provide local VPN-based filtering without an external VPN server or paid APIs.

## Milestone 2A status

This milestone adds a local UDP DNS filtering path over Android `VpnService`. The VPN installs only two host routes: synthetic IPv4 and IPv6 DNS resolver endpoints. It does not install a default route or route arbitrary destination traffic through the TUN. The app reports DNS filtering active only after a syntactically valid DNS query has been processed and a response written back to the TUN.

The engine parses a single-question DNS message, normalizes its domain, applies local allow/block rules (allowlist wins), returns NXDOMAIN for blocked domains, and forwards other queries to DNS servers advertised by the active underlying network. The upstream UDP socket is protected from the VPN route. An unavailable or invalid upstream response returns SERVFAIL. No browsing history is persisted or sent to ScamShield.

## Requirements

- Android Studio with Android SDK Platform 35
- JDK 17
- Gradle 8.9
- Android device or emulator running Android 8.0 (API 26) or later

## Open and build

1. Clone this repository and open its root folder in Android Studio.
2. Allow Gradle sync to complete and install Android SDK Platform 35 if prompted.
3. Build the debug APK:

   ```bash
   gradle :app:assembleDebug
   ```

4. Run JVM unit tests:

   ```bash
   gradle :app:testDebugUnitTest
   ```

The debug APK is generated at `app/build/outputs/apk/debug/app-debug.apk`.

## Architecture

- `core`: protection state and VPN lifecycle reconciliation.
- `dns`: bounded DNS question parsing, response validation, response construction, IPv4/IPv6 UDP packet parsing, and checksum generation.
- `filtering`: IDN-aware domain normalization and exact/subdomain allow/block matching.
- `blocklists`: explicit local rule-file import and durable add/remove operations for custom blocks and allows.
- `vpn`: DNS packet processor and Android `VpnService` TUN integration. Only UDP port 53 addressed to the two synthetic resolver IPs is supported.
- `app/src/test`: JVM tests use synthetic `.test` domains and constructed packets; they do not represent live threat intelligence or device network tests.

Local rules live in the app-private `files/blocklists/rules.txt` file. Supported lines are `advertising domain`, `tracking domain`, `phishing domain`, `malware domain`, `custom domain`, `allow domain`, plain domains (custom blocks), and standard `0.0.0.0 domain [domain ...]` hosts entries. There is no bundled production blocklist. `app/src/test/resources/test-blocklist.txt` contains only documentation-reserved `.test` names and is not included in the app.

Rule files are read only when explicitly imported by the user or updated through the local rule API. No lists are downloaded automatically. The parser and repository are designed so a future, explicitly invoked update source can supply validated rule content; no remote update client is implemented.

## VPN limitations and safety

- No external VPN server, paid API, analytics, or telemetry is used. Allowed DNS query contents are necessarily sent to the DNS resolver configured by the current network; that resolver can observe them.
- Only IPv4/IPv6 UDP DNS sent to the VPN-provided synthetic resolver endpoints is handled. Other destination traffic is not routed into the VPN. Unsupported or malformed packets to those endpoints are explicitly logged and rejected.
- DNS-over-HTTPS, DNS-over-TLS, applications using hardcoded DNS servers, non-UDP DNS, fragmented DNS packets, and unsupported DNS label encodings are not filtered. Android/app behavior can therefore bypass this engine.
- Forwarded DNS uses the underlying network's advertised UDP resolver. Resolver changes while the VPN is running may require restarting ScamShield to refresh the upstream list. If all upstreams fail, DNS requests receive SERVFAIL; the app does not fall back to an unfiltered resolver.
- Android requires VPN consent and can revoke it at any time. The service clears its state and closes the TUN on revoke, stop, or destruction. A start failure does not create an active-protection status.
- Unit tests exercise packet parsing and generated replies only. **No live Android device/emulator DNS traffic test has been performed here; do not treat this implementation as demonstrated real-world network protection until such testing confirms permitted queries resolve and blocked queries are denied without affecting ordinary connectivity.**

## Milestone 2B: install and validate on an Android device

The CI workflow uploads a debug APK as the `scamshield-ng-debug-apk` artifact after both the debug build and JVM unit tests succeed. Artifacts are retained for 14 days. This APK is for testing, not a Play Store release.

### Download and install

1. Open the repository's **Actions** tab and select the successful **Android CI** run for the Milestone 2B pull request.
2. Scroll to **Artifacts** and download `scamshield-ng-debug-apk`.
3. Extract the ZIP and locate `app-debug.apk`.
4. Transfer the APK to the Android device and install it. Android may ask you to allow installation from the browser or file manager used to open it. Only install an APK downloaded from this repository's own successful workflow run.
5. Open ScamShield NG. Keep the app in the foreground during the first test.

### Manual DNS smoke test

These steps test the current DNS-only path. They do not replace automated instrumentation or a packet capture.

1. On the device, set **Private DNS** to **Off** temporarily for this test. A strict Private DNS provider can use DNS-over-TLS and bypass this UDP-only test path. Restore your previous setting after testing.
2. Open ScamShield NG and add `ads.scamshield.test` using **Block domain**. This is a synthetic test name under the reserved `.test` top-level domain; it is not a real advertising or malicious domain.
3. Enable **Run DNS-only VPN** and approve Android's VPN connection prompt.
4. In Termux, install DNS utilities if needed: `pkg install dnsutils`.
5. Run `nslookup ads.scamshield.test`. Expected result: the DNS response indicates `NXDOMAIN` (the name does not exist).
6. Run `nslookup example.com`. Expected result: a normal DNS answer with one or more IP addresses.
7. Run `curl -I --max-time 15 https://example.com`. Expected result: an HTTP response header, showing ordinary HTTPS connectivity still works.
8. Return to ScamShield NG and turn the VPN off. Confirm the app reports DNS filtering off and repeat the allowed-domain lookup.

If the blocked lookup resolves, or the allowed lookup fails, record the exact command output and device/network details. Do not describe protection as verified until both blocked and allowed lookups behave as expected while the VPN is enabled.

### Lifecycle checks

- Start the VPN and confirm Android shows the VPN key/status indicator.
- Turn protection off from the app and confirm the VPN indicator disappears.
- Start it again, then revoke ScamShield's VPN permission from Android's VPN settings. Confirm the app returns to an off state.
- Re-open ScamShield and confirm it does not show stale active protection.

### Test boundaries

- The CI workflow runs a debug APK build and JVM unit tests; it does not run an Android emulator or a physical-device test.
- The manual DNS checks depend on the device's active network and Private DNS configuration.
- Only UDP port 53 requests directed to the VPN's synthetic DNS endpoints are handled. DNS-over-HTTPS, DNS-over-TLS, hardcoded resolvers, TCP DNS, and fragmented packets are outside this milestone.
- Do not use real malicious domains for testing. The `.test` domain above is reserved for testing.
