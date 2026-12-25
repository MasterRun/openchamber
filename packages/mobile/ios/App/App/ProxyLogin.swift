import Capacitor
import CryptoKit
import Security
import UIKit
import WebKit

@objc(ProxyLoginPlugin)
public final class ProxyLoginPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "ProxyLoginPlugin"
    public let jsName = "ProxyLogin"
    public let pluginMethods: [CAPPluginMethod] = ["open", "cancel", "clear", "request"].map {
        CAPPluginMethod(name: $0, returnType: CAPPluginReturnPromise)
    }

    static func isLocal(_ url: URL?) -> Bool {
        guard let url, url.scheme == "capacitor", url.host == "localhost", url.port == nil,
              url.user == nil, url.password == nil else { return false }
        return ["", "/", "/index.html"].contains(url.path)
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
            // A WebKit navigation delegate is not a pre-send HTTP redirect veto.
            // Never construct a password request, even if the caller tries it directly.
            if call.getString("phase") == "password" {
                return call.reject("Managed writes unavailable", "UNAVAILABLE")
            }
            guard let login = LoginPage(call.getString("loginUrl")),
                  let base = LoginPage(call.getString("baseUrl")), login.isLogin(for: base),
                  let phase = call.getString("phase"), ["health", "session"].contains(phase),
                  call.options["body"] == nil,
                  let endpoint = base.endpoint(phase) else {
                return call.reject("Invalid request", "INVALID_ARGUMENT")
            }
            guard let store = LoginStore.acquire(key, login: login, target: base) else {
                return call.reject("Storage unavailable", "UNAVAILABLE")
            }
            guard phase != "session" || store.hasNoClientCredential else {
                return call.reject("Managed authentication unavailable", "UNAVAILABLE")
            }
            let task = LoginRequest(key: key, store: store, call: call, phase: phase, login: login, endpoint: endpoint)
            LoginRequest.active[key] = task
            task.start(owner: self.webView)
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

    func isLogin(for base: Self) -> Bool {
        guard path != "/", url.query == nil, base.url.query == nil,
              let health = base.endpoint("health"), let session = base.endpoint("session") else { return false }
        let route = path.hasSuffix("/") ? String(path.dropLast()) : path
        return ![base, health, session].contains { $0.origin == origin && $0.path == route }
    }

    func entry(for target: Self) -> Self? {
        var parts = URLComponents(url: url, resolvingAgainstBaseURL: false)
        parts?.queryItems = [URLQueryItem(name: "redirect_uri", value: target.publicURL)]
        return Self(parts?.string)
    }

    // Tinyauth may carry the configured return endpoint in redirect_uri.
    // Do not accept unrelated parameters or redirect chains.
    func hasSafeQuery(for target: Self) -> Bool {
        guard url.query != nil else { return true }
        guard let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems,
              items.count == 1, items[0].name == "redirect_uri",
              let destination = LoginPage(items[0].value) else { return false }
        return destination == target && destination.url.query == nil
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

    // Do not read or forward an existing credential through WebKit, or silently
    // downgrade an authenticated request to an anonymous one.
    var hasNoClientCredential: Bool {
        SecItemCopyMatching(query as CFDictionary, nil) == errSecItemNotFound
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

// Best-effort GET probes only. WebArchive is not a documented HTTP response
// format. Unexpected representations must fail closed and cannot enable runtime.
@available(iOS 17.0, *)
@MainActor
private final class LoginRequest: NSObject, WKNavigationDelegate {
    static var active: [String: LoginRequest] = [:]
    private let key: String
    private let store: LoginStore
    private let call: CAPPluginCall
    private let phase: String
    private let login: LoginPage
    private let endpoint: LoginPage
    private var browser: WKWebView?
    private var ownerObservation: NSKeyValueObservation?
    private var started = false
    private var response: [String: Any]?
    private var current: Bool { Self.active[key] === self }

    init(key: String, store: LoginStore, call: CAPPluginCall, phase: String, login: LoginPage, endpoint: LoginPage) {
        self.key = key
        self.store = store
        self.call = call
        self.phase = phase
        self.login = login
        self.endpoint = endpoint
    }

    func start(owner: WKWebView?) {
        var request = URLRequest(url: endpoint.url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 25)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        request.httpMethod = "GET"
        let config = WKWebViewConfiguration()
        config.websiteDataStore = store.data
        config.defaultWebpagePreferences.allowsContentJavaScript = false
        let page = WKWebView(frame: .zero, configuration: config)
        page.navigationDelegate = self
        browser = page
        ownerObservation = owner?.observe(\.url, options: [.new]) { [weak self] _, change in
            guard !ProxyLoginPlugin.isLocal(change.newValue ?? nil) else { return }
            DispatchQueue.main.async { self?.cancel() }
        }
        NotificationCenter.default.addObserver(self, selector: #selector(cancel),
                                               name: UIScene.didDisconnectNotification, object: nil)
        DispatchQueue.main.asyncAfter(deadline: .now() + 30) { [weak self] in self?.finish(nil) }
        if page.load(request) == nil { finish(nil) }
    }

    @objc func cancel() { finish(nil, cancelled: true) }

    private func finish(_ result: [String: Any]?, cancelled: Bool = false) {
        guard current else { return }
        Self.active[key] = nil
        ownerObservation = nil
        NotificationCenter.default.removeObserver(self)
        browser?.stopLoading()
        browser?.navigationDelegate = nil
        browser = nil
        guard var result else {
            return call.reject("Managed request stopped", cancelled ? "CANCELLED" : "UNAVAILABLE")
        }
        result["runtimeReady"] = false
        call.resolve(result)
    }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping @MainActor @Sendable (WKNavigationActionPolicy) -> Void) {
        guard current, action.targetFrame?.isMainFrame == true, !action.shouldPerformDownload,
              let page = LoginPage(action.request.url?.absoluteString) else {
            decisionHandler(.cancel)
            return finish(nil)
        }
        if !started, page == endpoint, page.url.query == nil,
           action.request.httpMethod == "GET" {
            started = true
            return decisionHandler(.allow)
        }
        decisionHandler(.cancel)
        // WebKit exposes the redirect destination but not its HTTP status. Map
        // only a known login destination to the classifier's redirect signal.
        guard started, page == login else { return finish(nil) }
        finish(["url": endpoint.publicURL, "status": 302, "location": login.publicURL])
    }

    func webView(_ webView: WKWebView, didReceive challenge: URLAuthenticationChallenge,
                 completionHandler: @escaping @MainActor @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        let trust = challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust
        completionHandler(trust ? .performDefaultHandling : .cancelAuthenticationChallenge, nil)
    }

    func webView(_ webView: WKWebView, decidePolicyFor navigationResponse: WKNavigationResponse,
                 decisionHandler: @escaping @MainActor @Sendable (WKNavigationResponsePolicy) -> Void) {
        guard current, started, response == nil, navigationResponse.isForMainFrame,
              let http = navigationResponse.response as? HTTPURLResponse, http.url == endpoint.url else {
            decisionHandler(.cancel)
            return finish(nil)
        }
        var result: [String: Any] = ["url": endpoint.publicURL, "status": http.statusCode]
        if let delay = http.value(forHTTPHeaderField: "Retry-After"), delay.utf8.count <= 9,
           !delay.isEmpty, delay.utf8.allSatisfy({ (48...57).contains($0) }) { result["retryAfter"] = delay }
        guard http.mimeType?.lowercased() == "application/json", navigationResponse.canShowMIMEType,
              http.value(forHTTPHeaderField: "Content-Disposition") == nil,
              http.expectedContentLength <= 524288 else {
            decisionHandler(.cancel)
            return finish(result)
        }
        result["contentType"] = "application/json"
        response = result
        decisionHandler(.allow)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        guard current, response != nil, webView.url == endpoint.url else { return finish(nil) }
        webView.createWebArchiveData { [weak self] archive in
            guard let self, self.current else { return }
            guard var result = self.response, let data = try? archive.get(), data.count <= 1048576,
                  let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any],
                  let main = plist["WebMainResource"] as? [String: Any],
                  (main["WebResourceMIMEType"] as? String)?.lowercased() == "application/json",
                  main["WebResourceURL"] as? String == self.endpoint.publicURL,
                  let bytes = main["WebResourceData"] as? Data, bytes.count <= 524288,
                  let json = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any],
                  let safe = self.classification(json, status: result["status"] as? Int) else {
                return self.finish(nil)
            }
            result["json"] = safe
            self.finish(result)
        }
    }

    private func classification(_ json: [String: Any], status: Int?) -> [String: Any]? {
        var safe: [String: Any] = [:]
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
                safe[field] = field == "serverId" ? value : "present"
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

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) { finish(nil) }
    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) { finish(nil) }
    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) { finish(nil) }
}

@available(iOS 17.0, *)
private final class LoginWindow: UIViewController, WKNavigationDelegate, WKUIDelegate {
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
        NotificationCenter.default.addObserver(self, selector: #selector(close),
                                               name: UIScene.didDisconnectNotification, object: nil)
        if page.load(URLRequest(url: login.url)) == nil { finish() }
    }

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        if navigationController?.presentingViewController == nil { finish() }
    }

    @objc private func close() { finish() }

    static func cancel(_ key: String) {
        if active?.key == key { active?.finish() }
    }

    func finish(returned: Bool = false) {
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
        call.resolve(["status": returned ? "returned" : "cancelled"])
    }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping @MainActor @Sendable (WKNavigationActionPolicy) -> Void) {
        guard Self.active === self, action.targetFrame?.isMainFrame == true,
              action.sourceFrame.isMainFrame, !action.shouldPerformDownload else {
            return decisionHandler(.cancel)
        }
        let page = LoginPage(action.request.url?.absoluteString)
        let method = action.request.httpMethod
        if let page, page == login, page.hasSafeQuery(for: target), method == "GET" {
            return decisionHandler(.allow)
        }
        // Never load the business page or treat a navigation as authentication.
        decisionHandler(.cancel)
        finish(returned: page == target && method == "GET" && action.request.url?.query == nil)
    }

    func webView(_ webView: WKWebView, decidePolicyFor response: WKNavigationResponse,
                 decisionHandler: @escaping @MainActor @Sendable (WKNavigationResponsePolicy) -> Void) {
        guard Self.active === self, response.isForMainFrame, response.canShowMIMEType,
              let http = response.response as? HTTPURLResponse, http.mimeType?.lowercased() == "text/html",
              http.value(forHTTPHeaderField: "Content-Disposition") == nil,
              let page = LoginPage(http.url?.absoluteString), page == login,
              page.hasSafeQuery(for: target) else {
            decisionHandler(.cancel)
            if response.isForMainFrame { finish() }
            return
        }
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
