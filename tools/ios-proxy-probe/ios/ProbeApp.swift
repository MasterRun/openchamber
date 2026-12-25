import Combine
import SwiftUI
import WebKit

@main
struct ProbeApp: App {
    @StateObject private var probe = Probe()
    var body: some Scene {
        WindowGroup {
            VStack {
                Text(probe.status).font(.caption.monospaced()).minimumScaleFactor(0.6)
                if let view = probe.business { Browser(view: view).id(ObjectIdentifier(view)) }
                if !probe.started { OriginForm(probe: probe) }
            }
            .padding()
            .sheet(isPresented: .constant(probe.login != nil)) {
                LoginSheet(probe: probe).interactiveDismissDisabled()
            }
        }
    }
}

private struct OriginForm: View {
    @ObservedObject var probe: Probe
    @State private var login = ""
    @State private var app = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Use only your HTTPS fixture on sibling .test hosts. Include ports, omit paths.")
            TextField("Login origin", text: $login)
            TextField("App origin", text: $app)
            if let fixture = try? Fixture(login: login, app: app) {
                Button("Start fixture checks") {
                    probe.start(fixture)
                    login = ""
                    app = ""
                }.buttonStyle(.borderedProminent)
            } else if !login.isEmpty && !app.isEmpty {
                Text("Check the HTTPS origins, sibling hosts and ports.").foregroundStyle(.secondary)
            }
        }
        .textFieldStyle(.roundedBorder)
        .keyboardType(.URL)
        .textInputAutocapitalization(.never)
        .autocorrectionDisabled()
        .privacySensitive()
    }
}

private struct LoginSheet: View {
    @ObservedObject var probe: Probe
    var body: some View {
        VStack {
            Text(String(probe.status.split(separator: "\n").last ?? "")).font(.caption.monospaced())
            if let view = probe.login { Browser(view: view).id(ObjectIdentifier(view)) }
            if probe.canCancel { Button("Cancel test login") { probe.cancel() } }
        }.padding()
    }
}

private struct Browser: UIViewRepresentable {
    let view: WKWebView
    func makeUIView(context: Context) -> WKWebView { view }
    func updateUIView(_ uiView: WKWebView, context: Context) {}
}

@MainActor
private final class Probe: NSObject, ObservableObject, WKNavigationDelegate {
    enum Step: String {
        case setup, baseline, cancelLogin, afterCancel, login, submitted, shared, separate, purge, cleared, done, failed
    }
    @Published var status = "Ready"
    @Published var business: WKWebView?
    @Published var login: WKWebView?
    @Published var canCancel = false
    @Published var started = false
    private var step: Step = .setup
    private var fixture: Fixture!
    private var formRules: WKContentRuleList!
    private var pageRules: WKContentRuleList!
    private let shared = WKWebsiteDataStore.nonPersistent()
    private let separate = WKWebsiteDataStore.nonPersistent()
    private var watchdog: Task<Void, Never>?
    private var initialRequest = false
    private var responseAccepted = false
    private var redirected = false
    private var expected: String {
        if step == .submitted { return fixture.callback }
        return login == nil ? fixture.page : fixture.form
    }

    private func stage(_ text: String, seconds: UInt64 = 20) {
        status += "\n" + text
        watchdog?.cancel()
        watchdog = Task { [weak self] in
            do { try await Task.sleep(nanoseconds: seconds * 1_000_000_000) } catch { return }
            self?.fail()
        }
    }

    func start(_ selected: Fixture) {
        guard !started else { return }
        fixture = selected
        started = true
        stage("Validate fixture and rules")
        Task {
            do {
                formRules = try await Fixture.rules(loginView: true)
                pageRules = try await Fixture.rules(loginView: false)
                guard step == .setup, shared !== separate else { return fail() }
                open(.baseline)
            } catch { fail() }
        }
    }

    private func close() {
        watchdog?.cancel()
        for view in [login, business].compactMap({ $0 }) {
            view.navigationDelegate = nil
            view.stopLoading()
        }
        login = nil
        business = nil
        canCancel = false
    }

    private func fail() {
        guard step != .failed, step != .done else { return }
        status += "\nFAIL: " + step.rawValue
        step = .failed
        close()
        fixture = nil
        erase()
    }

    private func erase() {
        Task {
            for store in [shared, separate] {
                await store.removeData(ofTypes: WKWebsiteDataStore.allWebsiteDataTypes(), modifiedSince: .distantPast)
            }
            if step == .purge { open(.cleared) }
        }
    }

    private func open(_ next: Step) {
        close()
        step = next
        stage(next.rawValue)
        let isForm = next == .login || next == .cancelLogin
        let store = next == .separate ? separate : shared
        let config = WKWebViewConfiguration()
        config.websiteDataStore = store
        config.defaultWebpagePreferences.allowsContentJavaScript = false
        config.userContentController = WKUserContentController()
        config.userContentController.add(isForm ? formRules : pageRules)
        let view = WKWebView(frame: .zero, configuration: config)
        guard view.configuration.websiteDataStore === store,
              view.configuration.userContentController.userScripts.isEmpty else { return fail() }
        view.isUserInteractionEnabled = false
        view.allowsLinkPreview = false
        view.navigationDelegate = self
        if isForm { login = view } else { business = view }
        initialRequest = true
        redirected = false
        responseAccepted = false
        guard let url = URL(string: expected), view.load(URLRequest(url: url)) != nil else { return fail() }
    }

    func cancel() {
        guard step == .cancelLogin, canCancel else { return fail() }
        open(.afterCancel)
    }

    func webView(_ view: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        let request = action.request
        let target = request.url?.absoluteString
        guard action.targetFrame?.isMainFrame == true, !action.shouldPerformDownload else {
            decisionHandler(.cancel); return fail()
        }
        if initialRequest, request.httpMethod == "GET", target == expected {
            initialRequest = false
        } else if step == .login, view.isUserInteractionEnabled, action.navigationType == .formSubmitted,
                  action.sourceFrame.isMainFrame, request.httpMethod == "POST", target == fixture.form {
            step = .submitted
            view.isUserInteractionEnabled = false
            responseAccepted = false
            stage("Check return")
        } else if step != .submitted || request.httpMethod != "GET" || target != fixture.callback {
            decisionHandler(.cancel); return fail()
        }
        decisionHandler(.allow)
    }

    func webView(_ view: WKWebView, didReceiveServerRedirectForProvisionalNavigation navigation: WKNavigation!) {
        guard step == .submitted, !redirected else { return fail() }
        redirected = true
    }

    func webView(_ view: WKWebView, didReceive challenge: URLAuthenticationChallenge,
                 completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return fail()
        }
        completionHandler(.performDefaultHandling, nil)
    }

    func webView(_ view: WKWebView, decidePolicyFor response: WKNavigationResponse,
                 decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void) {
        guard response.isForMainFrame, let http = response.response as? HTTPURLResponse,
              http.url?.absoluteString == expected, http.statusCode == 200, http.mimeType == "text/html",
              http.value(forHTTPHeaderField: "Content-Security-Policy")?.hasPrefix("default-src 'none'; connect-src 'self';") == true,
              !initialRequest, !responseAccepted, redirected == (step == .submitted) else {
            decisionHandler(.cancel); return fail()
        }
        responseAccepted = true
        decisionHandler(.allow)
    }

    func webView(_ view: WKWebView, didFinish navigation: WKNavigation!) {
        guard responseAccepted, view.url?.absoluteString == expected, view.hasOnlySecureContent else { return fail() }
        Task {
            do {
                let bare = try await view.callAsyncJavaScript(
                    "return !window.webkit?.messageHandlers || Reflect.ownKeys(window.webkit.messageHandlers).length === 0;",
                    arguments: [:], in: nil, contentWorld: .page)
                guard bare as? Bool == true, view === (login ?? business) else { return fail() }
                let signedIn = step == .shared
                try await check(view, login != nil ? "login" : "health", signedIn)
                switch step {
                case .baseline: open(.cancelLogin)
                case .cancelLogin:
                    canCancel = true
                    stage("Tap Cancel test login", seconds: 90)
                case .afterCancel: open(.login)
                case .login:
                    view.isUserInteractionEnabled = true
                    stage("Tap the synthetic form button", seconds: 90)
                case .submitted: open(.shared)
                case .shared:
                    for code in [301, 302, 303, 307, 308] {
                        stage("Reject \(code) once")
                        try await check(view, code, true)
                    }
                    for phase in ["stream", "abort"] {
                        stage(phase)
                        try await check(view, phase, true)
                    }
                    open(.separate)
                case .separate:
                    close()
                    step = .purge
                    stage("Erase stores")
                    erase()
                case .cleared:
                    close()
                    fixture = nil
                    step = .done
                    status += "\nPASS"
                default: fail()
                }
            } catch { fail() }
        }
    }

    private func check(_ view: WKWebView, _ phase: Any, _ signedIn: Bool) async throws {
        let result = try await view.callAsyncJavaScript(Checks.run,
            arguments: ["phase": phase, "signedIn": signedIn], in: nil, contentWorld: .defaultClient)
        guard result as? Bool == true, view === (login ?? business), view.url?.absoluteString == expected else {
            throw Failure.invalid
        }
    }

    func webView(_ view: WKWebView, didFail navigation: WKNavigation!, withError error: Error) { fail() }
    func webView(_ view: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) { fail() }
    func webViewWebContentProcessDidTerminate(_ view: WKWebView) { fail() }
}
