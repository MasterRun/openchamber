import WebKit

enum Failure: Error { case invalid }

struct Fixture {
    let login: String
    let app: String

    init(login: String, app: String) throws {
        func host(_ origin: String) throws -> [Substring] {
            guard origin.utf8.count <= 267,
                  origin.range(of: #"^https://[a-z0-9.-]+\.test(:[1-9][0-9]{0,4})?\z"#,
                               options: .regularExpression) != nil,
                  let parts = URLComponents(string: origin), let name = parts.host,
                  name.count <= 253, (parts.port ?? 443) <= 65535 else { throw Failure.invalid }
            let labels = name.split(separator: ".", omittingEmptySubsequences: false)
            guard labels.count >= 3, labels.allSatisfy({
                (1...63).contains($0.count) && !$0.hasPrefix("-") && !$0.hasSuffix("-")
            }) else { throw Failure.invalid }
            return labels
        }
        let a = try host(login), b = try host(app)
        guard a.first != b.first, a.dropFirst() == b.dropFirst() else { throw Failure.invalid }
        self.login = login.replacingOccurrences(of: ":443$", with: "", options: .regularExpression)
        self.app = app.replacingOccurrences(of: ":443$", with: "", options: .regularExpression)
    }

    var form: String { login + "/fixture/login" }
    var callback: String { app + "/fixture/return" }
    var page: String { app + "/fixture/page" }

    // WebKit caches compiled lists on disk. Keep them independent of user input.
    // The navigation delegate pins the exact document origins. CSP and Fetch
    // same-origin mode further restrict the app's first-party data requests.
    @MainActor static func rules(loginView: Bool) async throws -> WKContentRuleList {
        let docs = loginView ? ["login", "return"] : ["page"]
        // Keep the synthetic sink reachable so a mistakenly followed redirect is observable.
        let paths = ["health", "counts", "events", "sink", "write/301", "write/302", "write/303", "write/307", "write/308"]
        let data = loginView ? [] : paths
        var rules: [[String: Any]] = [["trigger": ["url-filter": ".*"], "action": ["type": "block"]]]
        for path in docs + data {
            let pattern = #"^https://[a-z0-9.-]+\.test(:[0-9]+)?/fixture/"# + path + "$"
            var trigger: [String: Any] = ["url-filter": pattern, "url-filter-is-case-sensitive": true,
                                          "resource-type": [docs.contains(path) ? "document" : "raw"]]
            if data.contains(path) { trigger["load-type"] = ["first-party"] }
            rules.append(["trigger": trigger, "action": ["type": "ignore-previous-rules"]])
        }
        let encoded = String(decoding: try JSONSerialization.data(withJSONObject: rules), as: UTF8.self)
        return try await withCheckedThrowingContinuation { continuation in
            WKContentRuleListStore.default().compileContentRuleList(
                forIdentifier: loginView ? "oc-fixture-login" : "oc-fixture-page",
                encodedContentRuleList: encoded
            ) { list, _ in
                if let list { continuation.resume(returning: list) }
                else { continuation.resume(throwing: Failure.invalid) }
            }
        }
    }
}
