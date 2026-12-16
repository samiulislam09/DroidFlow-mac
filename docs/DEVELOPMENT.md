# Development

## Native local build

Swift 6.0+ / macOS SDK 14+ are required; the initial environment has Swift 6.1.2 and Command Line Tools. Open DroidFlow.xcodeproj with full Xcode for the shared application scheme, or use the independent Swift package. No third-party Swift dependencies or paid developer account are required. Minimum deployment target is macOS 14 on Intel and Apple Silicon.

```sh
scripts/swift.sh build
scripts/swift.sh run DroidFlow
scripts/swift.sh test
python3 scripts/check_contracts.py
python3 scripts/check_contracts.py --companion ../droidflow-android
```

SwiftPM run has different options from build/test; the helper supplies common scratch/cache options. Full XCTest needs Xcode; Command Line Tools alone compiled the app/probe but reported `no such module XCTest`. Select full Xcode through your own normal setup; this agent did not install Xcode or change xcode-select.

Managed environments may deny build output at the workspace volume and default home cache. Use an allowed temporary build root and cache overrides:

```sh
DF_BUILD_ROOT=/private/tmp/droidflow-development scripts/swift.sh build
DF_BUILD_ROOT=/private/tmp/droidflow-development scripts/verify-core.sh
```

verify-core.sh runs explicit Foundation/CryptoKit/Security smoke checks against the actual core object files; it does not substitute for the XCTest suite or hardware validation. It uses ephemeral keys and synthetic fixtures and never writes a production Keychain identity. Certificate system-trust validation is a separate integration check: `scripts/verify-core.sh --system-trust`. That check returned OSStatus -26276 here; the same error occurred for an independent root certificate. The original setup certificate also failed LibreSSL verification. The updated certificate passed OpenSSL 3 and the JVM pin check. See IMPLEMENTATION_STATUS.md. The default passing smoke checks include certificate encoding/key binding only; the full XCTest suite retains mandatory trust evaluation. Build-only execution never launches the app or phone probe.

## Xcode checks (full Xcode required)

```sh
xcodebuild -project DroidFlow.xcodeproj -scheme DroidFlow -configuration Release -destination 'generic/platform=macOS' ARCHS=x86_64 CODE_SIGNING_ALLOWED=NO build
xcodebuild -project DroidFlow.xcodeproj -scheme DroidFlow -configuration Release -destination 'generic/platform=macOS' ARCHS=arm64 CODE_SIGNING_ALLOWED=NO build
```

The application project links the local DroidFlowCore package product. It contains no remote package dependency. Xcode project/scheme syntax is checked locally; actual xcodebuild verification awaits full Xcode. CI supplies that environment and runs XCTest and architecture checks. SwiftLint configuration checks basic structural style; it is not a security/static-analysis audit.

## Universal bundles and DMG

```sh
scripts/package.sh
xcrun lipo -info dist/DroidFlow.app/Contents/MacOS/DroidFlow
scripts/package.sh --dmg
```

Packaging builds Release x86_64 and arm64 separately, merges with lipo, and verifies both slices. It creates DroidFlow.app and a separate CallAudioProbe.app. No Developer ID, notarization, distribution signing or paid account is used. Outputs are development artifacts, not a public release. Optionally ad-hoc sign locally with `codesign --force --sign - dist/DroidFlow.app` for your own development; never disable Gatekeeper globally. Public distribution needs externally supplied Developer ID signing/notarization credentials and a separate audited release process. DMG generation uses hdiutil and may be blocked in restricted environments. Workflows package artifacts only; nothing is published automatically.

## Explicit call-audio probe

Read CALL_AUDIO_FEASIBILITY.md and HARDWARE_TESTING.md first. Pair a phone yourself in macOS Bluetooth Settings, use a consenting test caller and invoke only when ready for possible audio-route changes. No automatic ADB setup or dialer replacement is performed.

```sh
# Help only; performs no Bluetooth connection:
scripts/swift.sh run CallAudioProbe
# Explicit hardware operation; replace the sample with your paired phone address:
open dist/CallAudioProbe.app --args --connect-paired-phone AA-BB-CC-DD-EE-FF
```

For visible stdout, launch `dist/CallAudioProbe.app/Contents/MacOS/CallAudioProbe --connect-paired-phone ADDRESS` from Terminal; use the bundle if Bluetooth privacy requires its usage description. The probe connects HFP/SCO for at most 30 seconds and lists CoreAudio stream counts. It does not route/record audio or place/accept calls. Exit 0 proves SCO connection only. No actual hardware probe has run in this session.

## Optional protocol interoperability test

From a workspace containing both repositories, run the following commands with Swift and a working Android Gradle environment. The normal build and unit suites do not need the companion checkout.

```sh
droidflow-macos/scripts/verify-core.sh --build-interop
DF_SWIFT_TEST_PEER="$PWD/droidflow-macos/.build/interop-peer" droidflow-android/gradlew -p droidflow-android :core:protocol:interopPeer
```

If DF_BUILD_ROOT is set, use the absolute peer path printed by the first command. The Kotlin test launches the Swift executable locally. It exchanges synthetic protocol frames through pipes and validates an ephemeral Swift certificate using the same verifier as the Android app. No production Keychain identity, phone, socket or remote service participates.
