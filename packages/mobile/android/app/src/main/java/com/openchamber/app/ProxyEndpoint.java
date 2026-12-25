package com.openchamber.app;

import java.util.regex.Pattern;
import okhttp3.HttpUrl;

/** Trust the configured origins and encoded paths, never a server-supplied destination. */
final class ProxyEndpoint {
    private static final Pattern AUTHORITY = Pattern.compile("[a-z0-9.-]+");
    final HttpUrl base;
    final HttpUrl login;
    private final String prefix;

    private ProxyEndpoint(HttpUrl base, HttpUrl login) {
        this.base = base;
        this.login = login;
        prefix = base.encodedPath().replaceFirst("/$", "");
    }

    static HttpUrl https(String raw) {
        if (raw == null || raw.length() > 32768 || !raw.startsWith("https://")
            || raw.indexOf('\\') >= 0 || raw.chars().anyMatch(c -> c <= 32 || c == 127)) return null;
        HttpUrl parsed = HttpUrl.parse(raw);
        if (parsed == null || !parsed.encodedUsername().isEmpty() || !parsed.encodedPassword().isEmpty()
            || parsed.fragment() != null || parsed.host().endsWith(".") || parsed.host().startsWith(".")
            || parsed.host().contains("..")) return null;
        // Reject URL parser disagreements, user info and path normalization.
        if (!raw.equals(parsed.toString()) && !raw.concat("/").equals(parsed.toString())) return null;
        return parsed;
    }

    static ProxyEndpoint parse(String base, String login) {
        HttpUrl target = configured(base);
        HttpUrl trusted = configured(login);
        if (target == null || trusted == null || trusted.encodedPath().matches("/|/(totp|continue)/?")) return null;
        return new ProxyEndpoint(target, trusted);
    }

    static HttpUrl resolved(HttpUrl base, String location) {
        if (base == null || location == null || location.isEmpty() || location.length() > 32768
            || location.contains("\\") || location.chars().anyMatch(c -> c <= 32 || c == 127)) return null;
        HttpUrl target = base.resolve(location);
        return target == null ? null : https(target.toString());
    }

    private static HttpUrl configured(String raw) {
        HttpUrl url = https(raw);
        if (url == null || url.query() != null || !AUTHORITY.matcher(url.host()).matches()
            || url.encodedPath().contains("%") || url.encodedPath().contains("//")) return null;
        return url;
    }

    private static boolean sameOrigin(HttpUrl a, HttpUrl b) {
        return a.scheme().equals(b.scheme()) && a.host().equals(b.host()) && a.port() == b.port();
    }

    HttpUrl endpoint(String path) {
        return base.newBuilder().encodedPath(prefix + path).build();
    }

    String entry() {
        return login.newBuilder().addQueryParameter("redirect_uri", base.toString()).build().toString();
    }

    boolean isReturn(String raw) {
        return base.equals(https(raw));
    }

    boolean isLoginPage(String raw) {
        HttpUrl url = https(raw);
        return url != null && sameOrigin(login, url) && login.encodedPath().equals(url.encodedPath()) && safeFlowQuery(url);
    }

    // Tinyauth v3-v5 navigates the same trusted origin through /totp and /continue after
    // the password XHR. These are exact paths, not a same-origin wildcard.
    boolean isLoginFlowPage(String raw) {
        HttpUrl url = https(raw);
        if (url == null || !sameOrigin(login, url) || !safeFlowQuery(url)) return false;
        String path = url.encodedPath();
        return path.equals(login.encodedPath()) || path.equals("/totp") || path.equals("/continue");
    }

    private boolean safeFlowQuery(HttpUrl url) {
        if (url.query() == null) return false;
        boolean redirect = false;
        boolean loginFor = false;
        for (int i = 0; i < url.querySize(); i++) {
            String name = url.queryParameterName(i);
            String value = url.queryParameterValue(i);
            if ("redirect_uri".equals(name)) {
                if (redirect || !isReturn(value)) return false;
                redirect = true;
            } else if ("login_for".equals(name)) {
                if (loginFor || !"app".equals(value)) return false;
                loginFor = true;
            } else {
                return false;
            }
        }
        return redirect;
    }

    boolean allowsLoginOrigin(String raw) {
        HttpUrl url = https(raw);
        return url != null && sameOrigin(login, url);
    }

    boolean isLoginRedirect(HttpUrl requested, int status, String location) {
        if (location == null || !location.equals(location.trim()) || location.contains("\\")) return false;
        boolean redirect = status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
        // Tinyauth answers browser-like probes with a redirect and API/nginx probes with
        // 401/403 JSON plus x-tinyauth-location. Both are challenges to the configured page.
        boolean challenge = status == 401 || status == 403;
        if (!redirect && !challenge) return false;
        HttpUrl resolved = resolved(requested, location);
        if (resolved == null || !sameOrigin(resolved, login) || !resolved.encodedPath().equals(login.encodedPath())) return false;
        // The challenge may name the probe or API URL. Never navigate to its query.
        if (resolved.query() == null) return true;
        boolean hasRedirect = false;
        boolean hasLoginFor = false;
        for (int i = 0; i < resolved.querySize(); i++) {
            String name = resolved.queryParameterName(i);
            String value = resolved.queryParameterValue(i);
            if ("redirect_uri".equals(name)) {
                if (hasRedirect || (!isReturn(value) && !requested.equals(https(value)))) return false;
                hasRedirect = true;
            } else if ("login_for".equals(name)) {
                if (hasLoginFor || !"app".equals(value)) return false;
                hasLoginFor = true;
            } else {
                return false;
            }
        }
        return hasRedirect;
    }

    HttpUrl runtime(String raw) {
        HttpUrl url = https(raw);
        if (url == null || !sameOrigin(base, url) || !url.encodedPath().startsWith(prefix + "/")) return null;
        String path = url.encodedPath().substring(prefix.length());
        String lower = path.toLowerCase(java.util.Locale.ROOT);
        if (lower.contains("%2f") || lower.contains("%5c") || lower.contains("%2e") || lower.contains("%25")
            || path.contains("//") || lower.startsWith("/api/client-auth/")) return null;
        return path.equals("/health") || path.equals("/api") || path.startsWith("/api/")
            || path.equals("/auth/session") ? url : null;
    }
}
