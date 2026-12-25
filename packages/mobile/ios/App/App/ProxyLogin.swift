import Capacitor
import CryptoKit
import Security
import UIKit
import WebKit

@objc(ProxyLoginPlugin)
public final class ProxyLoginPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "ProxyLoginPlugin"
    public let jsName = "ProxyLogin"
    public let pluginMethods: [CAPPluginMethod] = ["open", "cancel", "clear", "request", "send", "read", "stop", "releaseRuntime"].map {
        CAPPluginMethod(name: $0, returnType: CAPPluginReturnPromise)
    }

    static func isLocal(_ url: URL?) -> Bool {
        guard let url, url.scheme == "capacitor", url.host == "localhost", url.port == nil,
              url.user == nil, url.password == nil else { return false }
        return ["", "/", "/index.html"].contains(url.path)
    }

    @available(iOS 17.0, *)
    @MainActor
    static func socket(_ options: JSObject, request: URLRequest,
                       complete: @escaping @MainActor (URLRequest?, String) -> Void) {
        guard let instance = options["instanceId"] as? String, let lease = options["lease"] as? String,
              let url = request.url, url.scheme == "wss" else { return complete(nil, "") }
        let key = "ProxyLogin." + digest(instance)
        let raw = "https:" + url.absoluteString.dropFirst(4)
        guard let runtime = LoginRequest.ready[key], runtime.lease == lease,
              let destination = runtime.base.service(raw), LoginPage(String(raw.prefix { $0 != "?" })) != runtime.login else {
            return complete(nil, "")
        }
        runtime.store.data.httpCookieStore.getAllCookies { cookies in
            guard LoginRequest.ready[key]?.lease == lease,
                  let jar = URLSessionConfiguration.ephemeral.httpCookieStorage else { return complete(nil, "") }
            for cookie in cookies { jar.setCookie(cookie) }
            var outbound = request
            for (name, value) in HTTPCookie.requestHeaderFields(with: jar.cookies(for: destination) ?? []) {
                outbound.setValue(value, forHTTPHeaderField: name)
            }
            do {
                if let token = try runtime.store.credential() {
                    outbound.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
                } else if runtime.requiresToken { return complete(nil, "") }
            } catch { return complete(nil, "") }
            complete(outbound, lease)
        }
    }

    private func performLoginCall(_ call: CAPPluginCall, action: @escaping @MainActor (String) -> Void) {
        DispatchQueue.main.async {
            guard Self.isLocal(self.webView?.url), self.bridge?.viewController is BridgeViewController else {
                return call.reject("Local app required", "UNTRUSTED")
            }
            guard #available(iOS 17.0, *) else {
                return call.reject("Isolated login requires iOS 17", "UNAVAILABLE")
            }
            guard let id = call.getString("instanceId"), !id.isEmpty, id.utf8.count <= 256,
                  id == id.trimmingCharacters(in: .whitespacesAndNewlines) else {
                return call.reject("Invalid instance", "INVALID_ARGUMENT")
            }
            let key = "ProxyLogin." + digest(id)
            guard !LoginStore.clearing.contains(key) else { return call.reject("Logout in progress", "BUSY") }
            action(key)
        }
    }

    @objc func open(_ call: CAPPluginCall) {
        performLoginCall(call) { key in
            guard #available(iOS 17.0, *), let host = self.bridge?.viewController,
                  host.viewIfLoaded?.window?.windowScene?.activationState == .foregroundActive,
                  host.presentedViewController == nil, LoginWindow.active == nil, LoginRequest.active[key] == nil else {
                return call.reject("Login window unavailable", "BUSY")
            }
            guard let login = LoginPage(call.getString("loginUrl")),
                  let target = LoginPage(call.getString("returnUrl")), login.isLogin(for: target),
                  let entry = login.entry(for: target) else {
                return call.reject("Invalid login endpoints", "INVALID_ARGUMENT")
            }
            guard let store = LoginStore.acquire(key, login: login, target: target) else {
                return call.reject("Storage unavailable", "UNAVAILABLE")
            }
            let window = LoginWindow(key: key, login: entry, target: target, call: call, store: store)
            window.observeOwner(self.webView)
            LoginWindow.active = window
            let navigation = UINavigationController(rootViewController: window)
            navigation.modalPresentationStyle = .fullScreen
            navigation.isModalInPresentation = true
            host.present(navigation, animated: false)
            if navigation.presentingViewController == nil { window.finish() }
        }
    }

    @objc func request(_ call: CAPPluginCall) {
        performLoginCall(call) { key in
            guard #available(iOS 17.0, *) else { return call.reject("Unavailable", "UNAVAILABLE") }
            guard LoginRequest.active[key] == nil, LoginWindow.active?.key != key else {
                return call.reject("Operation in progress", "BUSY")
            }
            guard let login = LoginPage(call.getString("loginUrl")),
                  let base = LoginPage(call.getString("baseUrl")), login.isLogin(for: base),
                  let phase = call.getString("phase"), ["health", "session", "password"].contains(phase),
                  (phase == "password") == (call.options["body"] != nil),
                  let endpoint = base.endpoint(phase) else {
                return call.reject("Invalid request", "INVALID_ARGUMENT")
            }
            guard let store = LoginStore.acquire(key, login: login, target: base) else {
                return call.reject("Storage unavailable", "UNAVAILABLE")
            }
            let task = LoginRequest(key: key, store: store, call: call, phase: phase, login: login, base: base, endpoint: endpoint.url)
            LoginRequest.active[key] = task
            task.start(owner: self.webView)
        }
    }

    @objc func send(_ call: CAPPluginCall) {
        performLoginCall(call) { key in
            if #available(iOS 17.0, *) { LoginRequest.send(key, call, owner: self.webView) }
        }
    }

    @objc func read(_ call: CAPPluginCall) {
        performLoginCall(call) { key in
            guard #available(iOS 17.0, *), let task = LoginRequest.stream(key, call) else {
                return call.reject("Stream closed")
            }
            task.read(call)
        }
    }

    @objc func stop(_ call: CAPPluginCall) {
        performLoginCall(call) { key in
            if #available(iOS 17.0, *) { LoginRequest.stream(key, call)?.cancel() }
            call.resolve()
        }
    }

    @objc func releaseRuntime(_ call: CAPPluginCall) {
        performLoginCall(call) { key in
            if #available(iOS 17.0, *), let lease = call.getString("lease"), LoginRequest.ready[key]?.lease == lease {
                LoginRequest.retire(key)
            }
            call.resolve()
        }
    }

    @objc func cancel(_ call: CAPPluginCall) {
        performLoginCall(call) { key in
            if #available(iOS 17.0, *) {
                LoginRequest.active[key]?.cancel()
                LoginWindow.cancel(key)
            }
            call.resolve()
        }
    }

    @objc func clear(_ call: CAPPluginCall) {
        performLoginCall(call) { key in
            if #available(iOS 17.0, *) {
                LoginStore.clearing.insert(key)
                LoginRequest.active[key]?.cancel()
                LoginWindow.cancel(key)
                LoginStore.clear(key) { removed in
                    LoginStore.clearing.remove(key)
                    if removed { call.resolve() } else { call.reject("Logout incomplete", "UNAVAILABLE") }
                }
            }
        }
    }
}

private func digest(_ value: String) -> String {
    Data(SHA256.hash(data: Data(value.utf8))).base64EncodedString()
}

// Compare encoded paths, not decoded URL.path, which can lose a trailing slash.
private struct LoginPage: Equatable {
    let url: URL
    let origin: String
    let path: String

    init?(_ raw: String?) {
        guard let raw, raw.utf8.count <= 4096, !raw.contains("\\"),
              let parts = URLComponents(string: raw), parts.scheme == "https",
              let host = parts.host?.lowercased(), !host.isEmpty, !host.hasSuffix("."),
              parts.user == nil, parts.password == nil, parts.fragment == nil,
              let url = parts.url, url.absoluteString == raw else { return nil }
        let port = parts.port ?? 443
        let authority = host + (parts.port.map { ":\($0)" } ?? "")
        let suffix = parts.percentEncodedQuery.map { "?" + $0 } ?? ""
        let path = parts.percentEncodedPath
        guard (1...65535).contains(port), raw == "https://" + authority + path + suffix,
              host.range(of: "^[a-z0-9.-]+$", options: .regularExpression) != nil,
              !host.hasPrefix("."), !host.contains(".."),
              !path.contains("%"), !path.contains("//"),
              !path.split(separator: "/").contains(where: { $0 == "." || $0 == ".." }) else { return nil }
        self.url = url
        self.origin = "https://\(host):\(port)"
        self.path = path.isEmpty ? "/" : path
    }

    static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.origin == rhs.origin && lhs.path == rhs.path
    }

    var publicURL: String { String(url.absoluteString.prefix { $0 != "?" }) }

    func endpoint(_ phase: String) -> Self? {
        let base = publicURL.hasSuffix("/") ? String(publicURL.dropLast()) : publicURL
        return Self(base + (phase == "health" ? "/health" : "/auth/session"))
    }

    func service(_ raw: String) -> URL? {
        guard let parts = URLComponents(string: raw), let destination = parts.url,
              destination.absoluteString == raw, parts.fragment == nil,
              let page = Self(String(raw.prefix { $0 != "?" })), page.origin == origin else { return nil }
        let prefix = path.hasSuffix("/") ? String(path.dropLast()) : path
        guard page.path.hasPrefix(prefix + "/api/"),
              !page.path.lowercased().hasPrefix(prefix.lowercased() + "/api/client-auth/") else { return nil }
        return destination
    }

    func isLogin(for base: Self) -> Bool {
        guard path != "/", url.query == nil, base.url.query == nil,
              let health = base.endpoint("health"), let session = base.endpoint("session") else { return false }
        let route = path.hasSuffix("/") ? String(path.dropLast()) : path
        guard !["/totp", "/continue"].contains(route),
              !(origin == base.origin && ["/totp", "/continue"].contains(base.path)) else { return false }
        return ![base, health, session].contains { $0.origin == origin && $0.path == route }
    }

    func permits(_ page: Self, target: Self, started: Bool) -> Bool {
        guard page.origin == origin, page.hasSafeQuery(for: target) else { return false }
        return page == self || (started && ["/totp", "/continue"].contains(page.path))
    }

    func entry(for target: Self) -> Self? {
        var parts = URLComponents(url: url, resolvingAgainstBaseURL: false)
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        guard let encoded = target.publicURL.addingPercentEncoding(withAllowedCharacters: allowed) else { return nil }
        parts?.percentEncodedQuery = "redirect_uri=" + encoded
        return Self(parts?.string)
    }

    // Tinyauth may carry the configured return endpoint in redirect_uri.
    // Do not accept unrelated parameters or redirect chains.
    func hasSafeQuery(for target: Self) -> Bool {
        guard url.query != nil, let items = decodedQuery() else { return false }
        var redirect = false
        var loginFor = false
        for (name, value) in items {
            if name == "redirect_uri" {
                guard !redirect, let destination = LoginPage(value), destination == target,
                      destination.url.query == nil else { return false }
                redirect = true
            } else if name == "login_for" {
                guard !loginFor, value == "app" else { return false }
                loginFor = true
            } else {
                return false
            }
        }
        return redirect
    }

    // Forward-auth proxies answer browser-like probes with a redirect and API
    // clients with 401/403 JSON plus x-tinyauth-location. Both are challenges
    // to the configured login page; never trust a server-supplied destination.
    func isLoginRedirect(from requested: URL, target: Self, status: Int, location: String?) -> Bool {
        let redirect = [301, 302, 303, 307, 308].contains(status)
        guard redirect || status == 401 || status == 403 else { return false }
        guard let location, !location.isEmpty, location.utf8.count <= 32768,
              location == location.trimmingCharacters(in: .whitespacesAndNewlines),
              !location.contains("\\"),
              location.unicodeScalars.allSatisfy({ $0.value > 32 && $0.value != 127 }),
              let resolvedURL = URL(string: location, relativeTo: requested)?.absoluteURL,
              let resolved = LoginPage(resolvedURL.absoluteString),
              resolved.origin == origin, resolved.path == path else { return false }
        guard resolved.url.query != nil else { return true }
        guard let items = resolved.decodedQuery() else { return false }
        var hasRedirect = false
        var hasLoginFor = false
        for (name, value) in items {
            if name == "redirect_uri" {
                guard !hasRedirect, let destination = LoginPage(value),
                      destination.url == target.url || destination.url == requested else { return false }
                hasRedirect = true
            } else if name == "login_for" {
                guard !hasLoginFor, value == "app" else { return false }
                hasLoginFor = true
            } else {
                return false
            }
        }
        return hasRedirect
    }

    private func decodedQuery() -> [(String, String)]? {
        guard let raw = URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedQuery,
              !raw.isEmpty else { return nil }
        var items: [(String, String)] = []
        for field in raw.split(separator: "&", omittingEmptySubsequences: false) {
            let parts = field.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard let name = String(parts[0]).removingPercentEncoding, !name.isEmpty else { return nil }
            let value: String?
            if parts.count == 2 {
                value = String(parts[1]).removingPercentEncoding
            } else {
                value = ""
            }
            guard let value else { return nil }
            items.append((name, value))
        }
        return items
    }
}

@available(iOS 17.0, *)
@MainActor
private struct LoginStore {
    static var clearing = Set<String>()
    let id: UUID
    var data: WKWebsiteDataStore { WKWebsiteDataStore(forIdentifier: id) }

    private var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "ProxyLogin.client",
         kSecAttrAccount as String: id.uuidString]
    }

    func credential() throws -> String? {
        var attributes = query
        attributes[kSecReturnData as String] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(attributes as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let bytes = item as? Data, let value = String(data: bytes, encoding: .utf8),
              Self.valid(value) else { throw URLError(.userAuthenticationRequired) }
        return value
    }

    static func valid(_ value: String) -> Bool {
        value.range(of: "^oc_client_[A-Za-z0-9_-]{43}$", options: .regularExpression) != nil && value.utf8.count == 53
    }

    func save(_ value: String) -> Bool {
        guard Self.valid(value) else { return false }
        let changes: [String: Any] = [kSecValueData as String: Data(value.utf8),
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
        let status = SecItemUpdate(query as CFDictionary, changes as CFDictionary)
        if status == errSecItemNotFound {
            return SecItemAdd(query.merging(changes) { _, new in new } as CFDictionary, nil) == errSecSuccess
        }
        return status == errSecSuccess
    }

    // Only an opaque identifier and binding digest survive a restart. Never reuse
    // a retired store, even if WebKit finishes a previous request after logout.
    static func acquire(_ key: String, login: LoginPage, target: LoginPage) -> LoginStore? {
        let base = target.path.hasSuffix("/") ? String(target.path.dropLast()) : target.path
        let binding = digest([target.origin, base, login.origin, login.path].joined(separator: "\n"))
        let defaults = UserDefaults.standard
        if let record = defaults.dictionary(forKey: key) {
            guard record["retired"] == nil, let value = record["id"] as? String,
                  let id = UUID(uuidString: value) else { return nil }
            if record["binding"] as? String == binding { return LoginStore(id: id) }
            // A changed binding never reuses the previous partition. Finish
            // deletion before allowing another attempt, including after a crash.
            clearing.insert(key)
            clear(key) { _ in clearing.remove(key) }
            return nil
        }
        let id = UUID()
        defaults.set(["id": id.uuidString, "binding": binding], forKey: key)
        return LoginStore(id: id)
    }

    static func clear(_ key: String, completion: @escaping @MainActor (Bool) -> Void) {
        LoginRequest.retire(key)
        let defaults = UserDefaults.standard
        guard let record = defaults.dictionary(forKey: key) else { return completion(true) }
        guard let value = record["id"] as? String, let id = UUID(uuidString: value) else {
            return completion(false)
        }
        defaults.set(["id": value, "retired": true] as [String: Any], forKey: key)
        let status = SecItemDelete(LoginStore(id: id).query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { return completion(false) }
        // Release the navigation callback's view before deleting the whole store.
        DispatchQueue.main.async {
            WKWebsiteDataStore.remove(forIdentifier: id) { error in
                if error == nil { defaults.removeObject(forKey: key) }
                completion(error == nil)
            }
        }
    }
}

// The delegate runs on OperationQueue.main. Never follow a redirect, including
// 307/308 on a password submission. Each task owns an ephemeral cookie jar.
@available(iOS 17.0, *)
@MainActor
private final class LoginRequest: NSObject, @preconcurrency URLSessionDataDelegate {
    struct Runtime {
        let lease: String
        let store: LoginStore
        let login: LoginPage
        let base: LoginPage
        let requiresToken: Bool
    }
    static var ready: [String: Runtime] = [:]
    private static var streams: [String: LoginRequest] = [:]
    private static var verified = Set<UUID>()
    private static var locked = Set<UUID>()
    static var active: [String: LoginRequest] = [:]
    private let key: String
    private let store: LoginStore
    private let call: CAPPluginCall
    private let phase: String
    private let login: LoginPage
    private let base: LoginPage
    private let endpoint: URL
    private let streamId: String?
    private var session: URLSession?
    private var task: URLSessionDataTask?
    private var reader: CAPPluginCall?
    private var headersSent = false
    private var paused = false
    private var ended = false
    private var bytes = Data()
    private var tokenAttached = false
    private var ownerObservation: NSKeyValueObservation?
    private var response: [String: Any]?
    private var current: Bool {
        if let streamId { return Self.streams[streamId] === self }
        return Self.active[key] === self
    }

    init(key: String, store: LoginStore, call: CAPPluginCall, phase: String, login: LoginPage, base: LoginPage, endpoint: URL, streamId: String? = nil) {
        self.key = key
        self.store = store
        self.call = call
        self.phase = phase
        self.login = login
        self.base = base
        self.streamId = streamId
        self.endpoint = endpoint
    }

    static func retire(_ key: String) {
        if let runtime = ready.removeValue(forKey: key) { RuntimeWebSocketPlugin.retire(runtime.lease) }
        for stream in streams.values.filter({ $0.key == key }) { stream.cancel() }
    }

    static func stream(_ key: String, _ call: CAPPluginCall) -> LoginRequest? {
        guard let id = call.getString("id"), let request = streams[id], request.key == key,
              let lease = call.getString("lease"), ready[key]?.lease == lease else { return nil }
        return request
    }

    static func send(_ key: String, _ call: CAPPluginCall, owner: WKWebView?) {
        guard let runtime = ready[key], runtime.lease == call.getString("lease"),
              let id = call.getString("id"), UUID(uuidString: id) != nil, streams[id] == nil,
              let raw = call.getString("url") else {
            return call.reject("Invalid runtime request")
        }
        let metadata = ["health", "session"].first { runtime.base.endpoint($0)?.publicURL == raw }
        guard metadata == nil || call.getString("method") == "GET",
              let url = metadata.flatMap({ runtime.base.endpoint($0)?.url }) ?? runtime.base.service(raw),
              LoginPage(String(raw.prefix { $0 != "?" })) != runtime.login else { return call.reject("Invalid runtime endpoint") }
        let request = LoginRequest(key: key, store: runtime.store, call: call, phase: metadata ?? "runtime",
                                   login: runtime.login, base: runtime.base, endpoint: url, streamId: id)
        streams[id] = request
        request.start(owner: owner)
    }

    func start(owner: WKWebView?) {
        if streamId == nil, phase == "health" {
            Self.verified.remove(store.id)
            Self.locked.remove(store.id)
        } else if streamId == nil, !Self.verified.contains(store.id) { return finish(nil) }
        var request = URLRequest(url: endpoint, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: streamId == nil ? 14 : 90)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        request.httpMethod = "GET"
        request.setValue("capacitor://localhost", forHTTPHeaderField: "Origin")
        if phase == "password" {
            guard Self.locked.remove(store.id) != nil, let body = call.getObject("body"),
                  let password = body["password"] as? String, !password.isEmpty, password.utf8.count <= 32768,
                  let dedupe = body["dedupeKey"] as? String, !dedupe.isEmpty, dedupe.utf8.count <= 256 else { return finish(nil) }
            let payload: [String: Any] = ["password": password, "trustDevice": true, "issueClientToken": true,
                "clientLabel": "OpenChamber Mobile", "clientKind": "mobile", "devicePlatform": "ios",
                "dedupeKey": digest(store.id.uuidString + dedupe)]
            guard let data = try? JSONSerialization.data(withJSONObject: payload) else { return finish(nil) }
            request.httpMethod = "POST"
            request.httpBody = data
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        } else if phase == "runtime" {
            guard let method = call.getString("method"), ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"].contains(method),
                  let headers = call.getObject("headers") else { return finish(nil) }
            request.httpMethod = method
            for (name, raw) in headers {
                guard let value = raw as? String, !value.contains("\r"), !value.contains("\n") else { return finish(nil) }
                if ["accept", "content-type", "range", "if-none-match", "if-match", "last-event-id", "x-requested-with",
                    "x-opencode-directory", "x-opencode-directory-encoding", "x-opencode-capabilities", "x-openchamber-surface", "x-openchamber-provider",
                    "x-openchamber-model", "x-openchamber-part-shells", "x-openchamber-settings-global",
                    "x-openchamber-roots-only", "x-openchamber-machine-head",
                    "accept-language", "if-modified-since", "if-unmodified-since", "if-range", "cache-control",
                    "ngrok-skip-browser-warning"].contains(name.lowercased()) {
                    request.setValue(value, forHTTPHeaderField: name)
                }
            }
            if let encoded = call.getString("body") {
                guard method != "GET", method != "HEAD", let body = Data(base64Encoded: encoded) else { return finish(nil) }
                request.httpBody = body
            }
        }
        if phase == "session" || phase == "runtime" {
            do {
                if let token = try store.credential() {
                    request.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
                    tokenAttached = true
                } else if phase == "runtime", Self.ready[key]?.requiresToken == true { return finish(nil) }
            } catch { return finish(nil) }
        }
        ownerObservation = owner?.observe(\.url, options: [.new]) { [weak self] _, change in
            guard !ProxyLoginPlugin.isLocal(change.newValue ?? nil) else { return }
            DispatchQueue.main.async { self?.cancel() }
        }
        NotificationCenter.default.addObserver(self, selector: #selector(cancel),
                                               name: UIScene.didDisconnectNotification, object: nil)
        let outbound = request
        store.data.httpCookieStore.getAllCookies { [weak self] cookies in
            guard let self, self.current else { return }
            let config = URLSessionConfiguration.ephemeral
            config.urlCredentialStorage = nil
            config.urlCache = nil
            // Let Foundation enforce domain, path, Secure and expiry. Never
            // copy business response cookies back into the login browser.
            guard let jar = config.httpCookieStorage else { return self.finish(nil) }
            for cookie in cookies { jar.setCookie(cookie) }
            let session = URLSession(configuration: config, delegate: self, delegateQueue: .main)
            self.session = session
            let task = session.dataTask(with: outbound)
            self.task = task
            task.resume()
        }
    }

    @objc func cancel() { finish(nil, cancelled: true) }

    private func finish(_ result: [String: Any]?, cancelled: Bool = false) {
        guard current else { return }
        if let streamId { Self.streams[streamId] = nil } else { Self.active[key] = nil }
        ownerObservation = nil
        NotificationCenter.default.removeObserver(self)
        session?.invalidateAndCancel()
        session = nil
        task = nil
        if headersSent {
            if let result { reader?.resolve(result) } else { reader?.reject("Stream closed") }
            reader = nil
            return
        }
        guard let result else {
            return call.reject("Managed request stopped", cancelled ? "CANCELLED" : "UNAVAILABLE")
        }
        call.resolve(result)
    }

    func read(_ call: CAPPluginCall) {
        guard headersSent, reader == nil else { return call.reject("Invalid stream state") }
        reader = call
        drain()
    }

    private func drain() {
        if let reader, !bytes.isEmpty {
            let chunk = bytes.prefix(65536)
            bytes.removeFirst(chunk.count)
            self.reader = nil
            reader.resolve(["chunk": chunk.base64EncodedString()])
        }
        if ended {
            if bytes.isEmpty && reader != nil { finish(["done": true]) }
        } else if !paused && bytes.count > 262144 {
            paused = true
            task?.suspend()
        } else if paused && bytes.count < 131072 {
            paused = false
            task?.resume()
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        let trust = challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust
        completionHandler(trust ? .performDefaultHandling : .cancelAuthenticationChallenge, nil)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void) {
        guard current, let http = response as? HTTPURLResponse, Self.sameEndpoint(http.url, endpoint) else {
            completionHandler(.cancel)
            return finish(nil)
        }
        var result: [String: Any] = ["url": endpoint.absoluteString, "status": http.statusCode]
        let challengeLocation = http.value(forHTTPHeaderField: "Location")
            ?? http.value(forHTTPHeaderField: "x-tinyauth-location")
        if login.isLoginRedirect(from: endpoint, target: base, status: http.statusCode, location: challengeLocation) {
            completionHandler(.cancel)
            if streamId != nil {
                finish(["expired": true])
                return Self.retire(key)
            }
            result["location"] = login.publicURL
            return finish(result)
        }
        if (300...399).contains(http.statusCode), http.statusCode != 304 {
            completionHandler(.cancel)
            return finish(nil)
        }
        if phase == "runtime" {
            var headers: [String: String] = [:]
            for field in ["Content-Type", "Content-Range", "ETag", "Retry-After", "Last-Modified", "Accept-Ranges",
                          "Content-Disposition", "Link", "X-Next-Cursor", "X-Total-Count", "Cache-Control", "X-OpenChamber-Error"] {
                headers[field] = http.value(forHTTPHeaderField: field)
            }
            headersSent = true
            call.resolve(["status": http.statusCode, "headers": headers])
            return completionHandler(.allow)
        }
        if let delay = http.value(forHTTPHeaderField: "Retry-After"), delay.utf8.count <= 9,
           !delay.isEmpty, delay.utf8.allSatisfy({ (48...57).contains($0) }) { result["retryAfter"] = delay }
        guard http.mimeType?.lowercased() == "application/json",
              http.value(forHTTPHeaderField: "Content-Disposition") == nil,
              http.expectedContentLength <= 524288 else {
            completionHandler(.cancel)
            return finish(streamId == nil ? result : nil)
        }
        result["contentType"] = "application/json"
        self.response = result
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard current, bytes.count + data.count <= (headersSent ? 8388608 : 524288) else { return finish(nil) }
        bytes.append(data)
        if headersSent { drain() }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        guard current, error == nil else { return finish(nil) }
        if headersSent { ended = true; return drain() }
        guard var result = response, let status = result["status"] as? Int,
              let json = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any],
              let safe = classification(json, status: status) else { return finish(nil) }
        if streamId != nil { return finish(["status": status, "json": safe]) }
        if phase == "health", status == 200, safe["status"] != nil, safe["runtime"] != nil, safe["openchamberVersion"] != nil,
           call.getString("expectedServerId") == nil || call.getString("expectedServerId") == safe["serverId"] as? String {
            Self.verified.insert(store.id)
        } else if phase == "password", status == 200, safe["authenticated"] as? Bool == true {
            guard let value = json["clientToken"] as? String, store.save(value) else { return finish(nil) }
        } else if phase == "session" {
            Self.locked.remove(store.id)
            let authenticated = safe["authenticated"] as? Bool
            let locked = safe["locked"] as? Bool == true
            let client = safe["scope"] as? String == "client" && tokenAttached
            let disabled = safe["scope"] == nil && safe["disabled"] as? Bool == true
            if safe["tunnelLocked"] as? Bool != true {
                if status == 200, authenticated == true, !locked, safe["clientAuthRequired"] as? Bool != true, client || disabled {
                    let lease = Self.ready[key]?.lease ?? UUID().uuidString
                    Self.ready[key] = Runtime(lease: lease, store: store, login: login, base: base, requiresToken: client)
                    result["runtimeReady"] = true
                    result["lease"] = lease
                } else if (status == 401 && authenticated == false && locked) ||
                          (status == 200 && authenticated == true && !locked && safe["scope"] == nil) {
                    Self.retire(key)
                    Self.locked.insert(store.id)
                }
            }
        }
        result["json"] = safe
        finish(result)
    }

    private static func sameEndpoint(_ response: URL?, _ requested: URL) -> Bool {
        guard let response,
              let actual = URLComponents(url: response, resolvingAgainstBaseURL: false),
              let expected = URLComponents(url: requested, resolvingAgainstBaseURL: false),
              actual.scheme?.lowercased() == "https", expected.scheme?.lowercased() == "https",
              let actualHost = actual.host?.lowercased(), let expectedHost = expected.host?.lowercased(),
              !actualHost.isEmpty, actualHost == expectedHost,
              (actual.port ?? 443) == (expected.port ?? 443),
              actual.user == nil, actual.password == nil, actual.fragment == nil,
              (actual.percentEncodedPath.isEmpty ? "/" : actual.percentEncodedPath)
                == (expected.percentEncodedPath.isEmpty ? "/" : expected.percentEncodedPath),
              let actualQuery = canonicalQuery(actual), let expectedQuery = canonicalQuery(expected) else { return false }
        return actualQuery == expectedQuery
    }

    private static func canonicalQuery(_ components: URLComponents) -> [[String]]? {
        guard let raw = components.percentEncodedQuery, !raw.isEmpty else { return [] }
        var items: [[String]] = []
        for field in raw.split(separator: "&", omittingEmptySubsequences: false) {
            let parts = field.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            let name = String(parts[0]).removingPercentEncoding
            let value = parts.count == 2 ? String(parts[1]).removingPercentEncoding : ""
            guard let name, let value else { return nil }
            items.append([name, value])
        }
        return items.sorted { left, right in left[0] == right[0] ? left[1] < right[1] : left[0] < right[0] }
    }

    private func classification(_ json: [String: Any], status: Int?) -> [String: Any]? {
        var safe: [String: Any] = [:]
        if phase == "password", status == 401, json["error"] as? String == "Invalid credentials" {
            safe["error"] = "Invalid credentials"
        }
        if status == 429 {
            if let delay = json["retryAfter"] as? NSNumber, CFGetTypeID(delay) != CFBooleanGetTypeID(),
               (1...999999999).contains(delay.intValue), delay.doubleValue == Double(delay.intValue) {
                safe["retryAfter"] = delay.intValue
            }
        } else if phase == "health" {
            if json["status"] as? String == "ok" { safe["status"] = "ok" }
            for field in ["runtime", "openchamberVersion", "serverId"] where json[field] != nil {
                guard let value = json[field] as? String, !value.isEmpty, value.utf8.count <= 128,
                      value.range(of: "[^A-Za-z0-9._:+-]", options: .regularExpression) == nil else { return nil }
                safe[field] = value
            }
            for field in ["openCodeRunning", "isOpenCodeReady"] {
                if let value = json[field] as? NSNumber, CFGetTypeID(value) == CFBooleanGetTypeID() {
                    safe[field] = value.boolValue
                }
            }
            if json["opencodeBinarySource"] as? String == "shared-service" {
                safe["opencodeBinarySource"] = "shared-service"
            }
        } else {
            for field in ["authenticated", "locked", "tunnelLocked", "clientAuthRequired", "disabled"] where json[field] != nil {
                guard let flag = json[field] as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID() else { return nil }
                safe[field] = flag.boolValue
            }
            if json["scope"] != nil { safe["scope"] = json["scope"] as? String == "client" ? "client" : "other" }
        }
        return safe
    }

}

@available(iOS 17.0, *)
private final class LoginWindow: UIViewController, WKNavigationDelegate, WKUIDelegate {
    private var started = false
    static var active: LoginWindow?
    let key: String
    private let store: LoginStore
    private let login: LoginPage
    private let target: LoginPage
    private let call: CAPPluginCall
    private var browser: WKWebView?
    private var ownerObservation: NSKeyValueObservation?

    func observeOwner(_ owner: WKWebView?) {
        ownerObservation = owner?.observe(\.url, options: [.new]) { [weak self] _, change in
            guard !ProxyLoginPlugin.isLocal(change.newValue ?? nil) else { return }
            DispatchQueue.main.async { self?.finish() }
        }
    }

    init(key: String, login: LoginPage, target: LoginPage, call: CAPPluginCall, store: LoginStore) {
        self.store = store
        self.key = key
        self.login = login
        self.target = target
        self.call = call
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { return nil }

    override func viewDidLoad() {
        super.viewDidLoad()
        guard Self.active === self else { return }
        title = login.origin
        navigationItem.leftBarButtonItem = UIBarButtonItem(barButtonSystemItem: .cancel, target: self,
                                                           action: #selector(close))
        // A fresh configuration: no Capacitor controller, handlers or scripts.
        let config = WKWebViewConfiguration()
        config.websiteDataStore = store.data
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        let page = WKWebView(frame: .zero, configuration: config)
        page.navigationDelegate = self
        page.uiDelegate = self
        page.allowsLinkPreview = false
        browser = page
        view = page
        NotificationCenter.default.addObserver(self, selector: #selector(disconnected),
                                               name: UIScene.didDisconnectNotification, object: nil)
        if page.load(URLRequest(url: login.url)) == nil { finish() }
    }

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        if navigationController?.presentingViewController == nil { finish() }
    }

    @objc private func close() { finish("cancelled") }
    @objc private func disconnected() { finish() }

    static func cancel(_ key: String) {
        if active?.key == key { active?.finish("cancelled") }
    }

    func finish(_ status: String = "failed") {
        guard Self.active === self else { return }
        Self.active = nil
        ownerObservation = nil
        NotificationCenter.default.removeObserver(self)
        browser?.navigationDelegate = nil
        browser?.uiDelegate = nil
        browser?.stopLoading()
        if browser != nil { view = UIView() }
        browser = nil
        navigationController?.dismiss(animated: false)
        call.resolve(["status": status])
    }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping @MainActor @Sendable (WKNavigationActionPolicy) -> Void) {
        guard Self.active === self, action.targetFrame?.isMainFrame == true else {
            return decisionHandler(.cancel)
        }
        guard action.sourceFrame.isMainFrame, !action.shouldPerformDownload else {
            decisionHandler(.cancel)
            return finish("blocked")
        }
        let page = LoginPage(action.request.url?.absoluteString)
        let method = action.request.httpMethod
        if let page, login.permits(page, target: target, started: started), method == "GET" {
            started = true
            return decisionHandler(.allow)
        }
        // Never load the business page or treat a navigation as authentication.
        decisionHandler(.cancel)
        finish(started && page == target && method == "GET" && action.request.url?.query == nil ? "returned" : "blocked")
    }

    func webView(_ webView: WKWebView, decidePolicyFor response: WKNavigationResponse,
                 decisionHandler: @escaping @MainActor @Sendable (WKNavigationResponsePolicy) -> Void) {
        guard Self.active === self, response.isForMainFrame, response.canShowMIMEType,
              let http = response.response as? HTTPURLResponse, http.mimeType?.lowercased() == "text/html",
              http.value(forHTTPHeaderField: "Content-Disposition") == nil,
              let page = LoginPage(http.url?.absoluteString), started,
              login.permits(page, target: target, started: started) else {
            decisionHandler(.cancel)
            if response.isForMainFrame { finish("blocked") }
            return
        }
        guard http.statusCode == 200 else { decisionHandler(.cancel); return finish() }
        decisionHandler(.allow)
    }

    func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration,
                 for navigationAction: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? { nil }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) { finish() }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        if (error as NSError).code != NSURLErrorCancelled { finish() }
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        if (error as NSError).code != NSURLErrorCancelled { finish() }
    }
}
