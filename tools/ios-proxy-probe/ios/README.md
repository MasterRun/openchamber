# Standalone WebKit fixture probe

Open `FixtureProbe.xcodeproj` on macOS with full Xcode and an iPhoneOS SDK suitable for iOS 27. The shared `FixtureProbe` scheme builds only `ProbeApp.swift`, `Fixture.swift` and `Checks.swift`. No source edits or package downloads are required.

## Unsigned device IPA for LiveContainer

With Xcode selected for command-line builds and Python 3.9+ available, run from `tools/ios-proxy-probe/ios` on the Mac:

```sh
python3 -B package_unsigned.py
```

The script builds Release for a generic iOS device with signing disabled and uses macOS `ditto` to package `Payload/FixtureProbe.app` into `FixtureProbe.ipa` beside the script. Move an existing IPA first. Import the result into your existing LiveContainer setup. The script neither installs nor signs anything. An unsigned IPA is not directly installable on stock iOS. Guest compatibility, local network permission and WebKit behavior depend on the host; record the host version with results. For an optional signed run, open the project in Xcode, choose a development team and unique bundle ID under Signing & Capabilities, select the device and Run.

## Run the synthetic test

**Connectivity prerequisite:** [fixture.py](../fixture/README.md) listens only on the host's `127.0.0.1`. A phone's loopback is the phone itself. DNS pointing to the host's LAN address alone will not work. A physical device needs an existing isolated, device-restricted TCP path to the host loopback on each configured port, preserving TLS, SNI, Host and streaming. This project does not set up such a path. Without one, use the local checks or the simulator setup in the fixture guide.

1. Run the sibling `fixture` on an isolated test network. Use two dedicated HTTPS sibling hosts under a parent ending in `.test`, with working DNS and a test certificate trusted on the phone covering both names. Use one probe at a time because counts are shared. Allow local network access if required. Do not add ATS exceptions.
2. Enter the exact lowercase **Login origin** and **App origin** in the app, e.g. `https://login.oc.test:8443` and `https://app.oc.test:8443`. Include non-default ports. Omit paths and trailing slashes. The start button appears only for valid sibling hosts. The app holds the selection in memory for one run, with no saved defaults or origin logging. Compiled content rules contain generic fixture paths, never the typed origins. Use only the supplied synthetic fixture.
3. Run on the iOS 27 device and keep the app in the foreground. Tap **Start fixture checks**, then **Cancel test login** in the first sheet. The first form is inert. The app rechecks anonymous access in the same store. In the second sheet tap **Start synthetic session**. Each manual step has 90 seconds; automated stages have 20 seconds each. Relaunch for a fresh run.
4. Record the OS build, final assertion and last stage only. `PASS` requires a marked login and return document, authenticated health in a fresh business view sharing the login store, five rejected writes with individual count deltas `+1/+0`, incremental SSE, a separate aborted read, anonymous health in a different ephemeral store and anonymous health after erasing the original store. A return navigation alone cannot pass. On failure, the probe closes its views and requests store cleanup; only a completed run verifies cleanup.

The controllers register no script handlers or user scripts. Page JavaScript is disabled. A fixed page-world check looks for visible handlers; the remaining checks use WebKit’s isolated client world. The handler check supplements construction by inspection; reflection alone cannot prove absence of every possible native capability. The login sheet owns a separate web view. Content rules restrict document and raw request paths by role. The app sink remains observable for a faulty redirect implementation. No response data or exception text is displayed.

The stream check requires two complete events at least 1 s apart at the reader (the server waits 1.25 s). The cancellation check requires `AbortError` on a pending read after the first event. It does not establish when the server observes a disconnect. Write counts are snapshots, not proof against arbitrarily late retries.

## Windows joint check

From `tools/ios-proxy-probe` with Python 3.11+, OpenSSL and Node.js 22+ on PATH:

```powershell
py -3 -B ios/joint.py
```

The check creates a temporary certificate and key inside this folder and removes them on exit. It runs the sibling fixture over verified loopback HTTPS and the function from `Checks.swift` in Node. Python verifies the actual HTML markers, form and redirect targets, maintains two temporary cookie jars, forwards real JSON and SSE data, and closes the second stream on cancellation. The DOM, manual interaction, Fetch rejection and abort behavior are simulated. `node ios/check.mjs` runs offline negative controls. Neither check compiles Swift or tests WebKit.

The app page and all its fetches share one origin. Login crosses origins by a form redirect within one test site, with a synthetic parent-domain marker. This cannot establish compatibility with a production proxy, cross-site authentication, a native bridge, CORS or production cookie scope.
