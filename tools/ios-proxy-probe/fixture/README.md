# Local HTTPS fixture

Run from this directory with Python 3.11+, the OpenSSL CLI and Node.js 22+ on PATH:

```powershell
py -3 -B check.py
```

The check generates a one-day test certificate and key in a temporary directory here and removes them on exit. Its TLS client trusts only that certificate and verifies each DNS name. Connections go directly to IPv4 loopback with the named site's SNI and Host. No proxy, DNS setup, system trust changes, browser profile or existing credentials are needed. A fresh in-memory cookie jar handles the marker. The check submits the fixed form itself; it does not exercise a browser, WebKit cookie policy or iOS.

The check verifies route separation, fixed HTML, health before and after the form, two SSE events arriving at least one second apart, rejected writes, and five redirect responses without following them. After these assertions it calls the fixed sink directly with GET and POST to prove both increment its counter. Each run uses fresh process-local counters. Failures report only a stage.

## Tinyauth document navigation

The same check starts with a fresh cookie jar for this case. Python loads each HTTPS document and sends its script to `screen.mjs` in a fresh Node process. The runner simulates a button click, Fetch and `window.location`. Python submits only the expected JSON POSTs to the login origin, passes the responses back, checks the exact navigation calls and loads their destinations. No redirect is followed automatically.

For an isolated browser with the prerequisites below, start the server with login port 8443 and app port 9443. Open `https://login.oc.test:8443/login?redirect_uri=https%3A%2F%2Fapp.oc.test%3A9443%2Ffixture%2Fpage`. Click **Sign in with synthetic data** and **Submit synthetic code**. Expect two root-relative `replace` calls on the login origin (`/totp`, then `/continue`), each retaining the one encoded target, then `assign` to `https://app.oc.test:9443/fixture/page` showing **Business probe**. The buttons use fixed synthetic values. No actual credentials, OTP generation or business session are involved.

The fixture accepts only this canonical query for its configured app origin. Missing or repeated parameters, HTTP, a lost custom port, a sibling host or a different path return 400 without a script or Location header. Premature steps return 403. This tests the fixture's policy. A WebView still needs separate checks for native navigation decisions, actual script execution, history and cookie handling. The standalone Swift probe below deliberately disables page JavaScript and restricts paths; its original `/fixture/login` flow cannot run this case.

Upstream references: [v3.6.2](https://github.com/tinyauthapp/tinyauth/tree/v3.6.2/frontend/src/pages), [v4.1.0](https://github.com/tinyauthapp/tinyauth/tree/v4.1.0/frontend/src/pages), [v5.2.0](https://github.com/tinyauthapp/tinyauth/tree/v5.2.0/frontend/src/pages) (`login-page.tsx`, `totp-page.tsx`, `continue-page.tsx`). The fixture uses v4/v5 `/api/user/login` and `/api/user/totp`; v3 uses `/api/login` and `/api/totp` and sets `location.href` on return. It models only the `totpPending` app branch with `redirect_uri`. It omits the post-code delay, warning UI, and [v5 alternate login destinations](https://github.com/tinyauthapp/tinyauth/blob/v5.2.0/frontend/src/lib/hooks/login-for.ts).

## Connect a local iOS simulator

Use an isolated test environment where both names already resolve to this machine's loopback and the simulator already trusts a dedicated test certificate covering both names. If those prerequisites are missing, stop at the automatic check. Keep the test certificate chain and unencrypted test key outside the repository. Do not use deployment keys or relax certificate validation.

```sh
python3 -B fixture.py https://login.oc.test:8443 https://app.oc.test:8443 /path/to/test-chain.pem /path/to/test.key
```

Arguments are the exact login and app origins, then test chain and key paths. Use distinct lowercase sibling hosts under a dedicated `.test` parent, without trailing slashes. Ports may differ. The server binds only `127.0.0.1`. Stop with Ctrl+C. Run one probe at a time.

1. Configure the same origins in the probe. Use a fresh nonpersistent `WKWebsiteDataStore` instance for both windows. Load only the fixed app `/fixture/page` and login `/fixture/login` documents in their respective views. Both contain the `oc-ios-v1` head marker. Check initial app `/fixture/health` for `authenticated: false`.
2. In the bridge-free login window, tap **Start synthetic session**. The empty same-origin form POST to `/fixture/login` sets a `Secure; HttpOnly; SameSite=Strict` parent-domain marker scoped to `/fixture/` and returns 303. Allow only the exact configured app `/fixture/return` as the cross-origin destination. Recheck health from the business view for `fixture: "oc-ios-v1"` and `authenticated: true`. The marker grants no access. Never copy cookies or infer success from navigation alone.
3. Read `/fixture/events` as a stream. Expect `first` then `second` with a 1.25-second server delay. The stream closes; stop any automatic reconnect.
4. For each of 301, 302, 303, 307 and 308, GET `/fixture/counts`, POST exactly `oc-ios-v1` (UTF-8, no newline, `text/plain` with optional UTF-8 charset) to `/fixture/write/{code}` with redirects disabled, then GET counts again. Require deltas `writes: +1`, `sinks: +0`. Even when a browser hides the redirect response, a sink hit fails that round. Never retry a write automatically.
