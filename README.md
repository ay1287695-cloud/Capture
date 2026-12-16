# Game Traffic Capture

An Android app that captures a game's own network traffic (HTTP, HTTPS via
on-device MITM, raw TCP, and UDP) while you play, for building other RE
tools from the captured data — the same general purpose as the Free Fire
`uid:password -> JWT` proxy worked on earlier in this session, generalized
into a reusable capture tool instead of one hardcoded flow.

## Architecture, in one paragraph

A `VpnService` captures every IP packet the device sends. For each new TCP
connection, a hand-written minimal TCP state machine (`TcpSession`)
impersonates a server to the app over the tun device, while a background
thread opens a **real** connection to the actual destination (`protect()`ed
so it doesn't loop back through our own VPN) and relays bytes both ways.
Port 80 is tapped and parsed as HTTP directly. Ports 443/8443 go through
`MitmTlsBridge`, which terminates TLS using a certificate generated
on-device (signed by a root CA you generate and explicitly choose to
install) and opens a second, real TLS connection to the actual server,
logging decrypted HTTP in between. Everything else is relayed as opaque
bytes with a hex preview. UDP gets a simple two-way NAT relay so
UDP-based gameplay keeps working; payloads are logged as size/flow
summaries, not decoded.

## Build status

**Not built or run here.** I don't have network access or an Android SDK
in this sandbox, so none of this has been compiled, let alone run against
a real APK on a device. The GitHub Actions workflow (`.github/workflows/android-build.yml`)
is where this gets a real compiler for the first time — push this repo and
let it run `gradle assembleDebug`. Expect to iterate: dependency versions
(AGP 8.5.0, Kotlin 1.9.24, Bouncy Castle 1.78.1, androidx versions) are my
best current picks, not verified against this exact combination.

Build locally:
```
./gradlew assembleDebug      # once you've generated a wrapper, or:
gradle assembleDebug          # with Gradle 8.7+ installed directly
```

## First-run checklist (in order)

1. **Build via CI**, download the debug APK artifact, install it (`adb
   install app-debug.apk` or sideload).
2. Open the app, tap **Install Root CA**. Android will show its standard
   "do you trust this certificate" prompt — this is the on-device CA the
   app just generated for itself; nothing is downloaded or sent anywhere.
3. Tap **Start Capture**, accept the system VPN consent dialog (every
   Android VPN app shows this — it is not specific to anything suspicious
   about this app, it's required for any `VpnService`).
4. **Test against something that is NOT the game first** — open a browser
   to any plain HTTP site and any HTTPS site. You should see entries
   appear with parsed headers/bodies. This isolates whether the tun/TCP
   engine and MITM bridge work at all before you add the game's own
   quirks (possible pinning, non-HTTP ports, etc.) into the picture.
5. Only then launch the actual game and play normally.
6. **Stop Capture**, then **Export JSON** to get a shareable file, or pull
   `session_*.jsonl` from `Android/data/com.hackingeverything.trafficcapture.debug/files/sessions/`
   for the live append-only log of the run.

## Known limitations (stated up front, not discovered the hard way)

- **The custom TCP engine has no retransmission/reordering logic.** It
  relies on the app↔tun path being local and effectively lossless (see the
  doc comment at the top of `TcpSession.kt` for the reasoning) and instead
  does real TCP backpressure (withholding ACKs) when a relay thread falls
  behind. If connections stall or reset in practice, this file is where to
  look first — it is the single highest-risk, least-tested part of this
  project.
- **Certificate pinning defeats the HTTPS MITM for that host**, by design
  — that's what pinning is for. `MitmTlsBridge` detects the failed
  handshake, RSTs the connection so the app can retry, remembers the host
  for the rest of the run, and relays it raw (undecrypted) from then on —
  the game keeps working, you just don't get decoded HTTP for that host.
  Defeating pinning itself needs a different tool (e.g. a Frida script
  patching the app's own certificate check) — out of scope here.
- **HTTP/2 is not parsed.** If a target negotiates `h2` over TLS, bytes
  fall through to raw logging instead of `HttpMessageParser`. The Free
  Fire login flow reverse engineered earlier in this session uses plain
  libcurl HTTP/1.1, so this shouldn't bite for that specific target.
- **QUIC/HTTP3 over UDP is relayed but not decrypted or decoded.** Same
  reasoning as HTTP/2 — a real QUIC MITM is a materially bigger project.
- **IPv6 is not handled** — only IPv4 packets are parsed; IPv6 ones are
  silently skipped by `IpPacket.parse()`.
- **No Room/SQLite** — capture data lives in memory plus an append-only
  `.jsonl` file per run (`CaptureStore`/`JsonExporter`). This was a
  deliberate simplicity choice (one less untested dependency — Room's
  annotation processor — in a build nobody has compiled yet), not an
  oversight; swapping in Room later only touches those two files.
- **The notification's small icon reuses the full-colour launcher icon**
  instead of a dedicated flat silhouette drawable — cosmetic only.
- `MainActivity`'s Start/Stop button label can be momentarily wrong across
  an activity recreation (e.g. rotation) since capture state isn't
  persisted outside the service; functionally harmless, just a label.

## What's genuinely novel vs. this session's earlier Free Fire work

This app doesn't know anything about Free Fire, OB55/OB56, or
`MajorLogin` specifically — it's a general capture tool. Once you run it
against the actual game, the exported `.jsonl`/JSON is exactly the kind of
real traffic capture that was described as the recipe at the end of the
earlier answer in this conversation: feed the new `MajorLogin`
request/response pair back and the AES key/header/version questions from
that answer get settled from real data instead of guesses.

## Permissions this app asks for, and why

- `BIND_VPN_SERVICE` / the system VPN consent dialog — required to run a
  `VpnService` at all.
- `POST_NOTIFICATIONS` — the capture-running notification is a foreground
  service requirement on Android 8+, not optional telemetry.
- `QUERY_ALL_PACKAGES` — used only by `AppUidResolver` to turn a
  connection's owning UID into a package name for labeling entries in the
  UI; never sent anywhere.
