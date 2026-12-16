# DroidFlow for macOS

**Android meets macOS**

DroidFlow is an MIT-licensed, local-first native Android-to-Mac connectivity project. The goal is secure phone integration over local Wi-Fi, with Bluetooth investigated for cellular calls. It requires no account, mandatory cloud, external database, subscription, paid API, advertising or default telemetry.

**Current state: initial development setup, not a production-ready connectivity application.** The user requested a commit checkpoint before continuing. Secure pairing and phone-to-Mac connectivity are not implemented yet. This is not a release announcement or a claim that the full feature set works.

## What exists

A native SwiftUI/AppKit application, independent Swift package and Xcode application project, protocol/security core, Keychain boundary, public-API Bluetooth feasibility probe and Universal Binary packaging configuration.

Both repositories contain the same versioned protocol specification, typed payload contracts, synthetic fixtures, automated test suites, documentation, CI and unsigned release-candidate configurations. Local build and test evidence, including blockers, is in [implementation status](docs/IMPLEMENTATION_STATUS.md).

| Capability | Actual implementation status |
|---|---|
| Native project and protocol/security foundations | Implemented setup; verification varies by toolchain |
| Actual local phone information | Android source implemented; device execution unverified |
| QR pairing, discovery, pinned TLS/WSS, trusted devices, reconnect | Planned Phase 1; no end-to-end connection |
| Notifications and supported actions/replies | Planned Phase 2; no third-party message history access |
| SMS and contacts | Planned Phase 3; MMS/RCS unavailable |
| Cellular controls and two-way audio | Planned Phase 4; hardware feasibility open |
| Clipboard, files/photos, menu bar/login | Planned Phase 5; file-safety helpers only |
| Screen mirroring | Planned Phase 6; no remote touch control |
| Production hardening/signing/hardware acceptance | Not completed |

## Requirements and installation

macOS 14 or newer, Intel x86_64 or Apple Silicon arm64. Development requires Swift 6.0+ and macOS SDK 14+; full Xcode is needed for XCTest and xcodebuild. Command Line Tools can build the app and probe. No paid Apple developer account is needed for local unsigned builds.

No public binaries or remote repository URLs are configured. Build the local app bundle with scripts/package.sh and open dist/DroidFlow.app. These are unsigned development artifacts; public signing/notarization is not configured. See [development instructions](docs/DEVELOPMENT.md) for commands, toolchain blockers, architecture checks and release differences.

## Build and test

```sh
scripts/swift.sh build
scripts/swift.sh test
python3 scripts/check_contracts.py
```

If the managed workspace blocks Swift cache/build writes, set DF_BUILD_ROOT=/private/tmp/droidflow-development. Command Line Tools lacks XCTest; use full Xcode for the complete suite. scripts/verify-core.sh provides separately identified smoke checks.

## Pairing

Pairing is not available at this checkpoint. Phase 1 will display a short-lived single-use QR on Mac containing the endpoint, server identity/fingerprint and random secret; Android will verify it and both users will explicitly confirm trust. Manual entry must carry the same authenticated pairing data; an IP alone cannot establish trust. Discovery will find new addresses without a fixed IP. See [protocol](docs/PROTOCOL.md).

## Permissions and security

The current Android shell uses only network-state permission. The macOS shell requests no runtime permissions. No SMS/default dialer/microphone/contacts/storage access is silently requested. Future capabilities must follow explicit permission grants; [permission details](docs/PERMISSIONS.md) distinguish roles, Google Play restrictions and sideloading considerations.

The intended transport uses pinned TLS and device-specific P-256 identities, Android Keystore/macOS Keychain trust, consent-based pairing and revocation. Only offline foundations exist so far; [security model and remaining release gates](docs/SECURITY.md) distinguish working primitives from pending integration. Never disable TLS verification or log private message contents, numbers, OTPs or pairing secrets.

## Troubleshooting and limits

- Missing Gradle/dependencies or UnknownHostException: restore normal dependency-download access; do not replace the pinned toolchain with cached incompatible versions.
- Missing XCTest/xcodebuild: full Xcode is required; Command Line Tools alone is insufficient.
- No phone connection: connectivity is not implemented at this checkpoint. There is no hidden demo session.
- Call audio: macOS public HFP/SCO APIs warrant testing; two-way audio on Galaxy A52s/Sequoia is unverified. Ordinary Android microphone permissions cannot capture cellular audio. Read [the investigation](docs/CALL_AUDIO_FEASIBILITY.md).
- Future local networking requires a reachable same LAN; client isolation, sleeping Macs, Android Doze/One UI power controls and revoked permissions can limit reliability. No hardware compatibility or performance result is fabricated.

## Companion and contributions

Companion repository: [droidflow-android](../droidflow-android/README.md) (local sibling link until you create remotes). Each project has its own Git repository and builds without the companion checkout; no submodule/shared package is used. No automatic commits or pushes are made.

Read [CONTRIBUTING.md](CONTRIBUTING.md), [architecture](docs/ARCHITECTURE.md), [hardware checklist](docs/HARDWARE_TESTING.md), [roadmap](docs/ROADMAP.md) and [AGENTS.md](AGENTS.md). The project is [MIT licensed](LICENSE); dependencies retain their own licenses. See [SECURITY.md](SECURITY.md) before sharing vulnerability reports.
