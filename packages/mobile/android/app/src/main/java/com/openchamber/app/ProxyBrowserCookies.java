package com.openchamber.app;

import android.webkit.CookieManager;
import androidx.webkit.CookieManagerCompat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import okhttp3.Cookie;
import okhttp3.CookieJar;
import okhttp3.HttpUrl;

/** Chromium owns the isolated cookie store, including HttpOnly and expiry. */
final class ProxyBrowserCookies implements CookieJar {
    private final CookieManager manager;
    private final boolean cookieInfoSupported;

    ProxyBrowserCookies(CookieManager manager, boolean cookieInfoSupported) {
        this.manager = manager;
        this.cookieInfoSupported = cookieInfoSupported;
    }

    @Override public List<Cookie> loadForRequest(HttpUrl url) {
        List<Cookie> found = new ArrayList<>();
        for (String header : headers(url)) {
            Cookie cookie = Cookie.parse(url, header);
            if (cookie != null && cookie.matches(url) && cookie.expiresAt() > System.currentTimeMillis()
                && !header.matches("(?is).*;\\s*partitioned(?:;.*)?$")) found.add(cookie);
        }
        return found;
    }

    private List<String> headers(HttpUrl url) {
        if (cookieInfoSupported) {
            try { return CookieManagerCompat.getCookieInfo(manager, url.toString()); }
            catch (RuntimeException unavailable) { /* older WebView */ }
        }
        String header = manager.getCookie(url.toString());
        if (header == null || header.isEmpty()) return Collections.emptyList();
        return Arrays.asList(header.split(";\\s*"));
    }

    @Override public void saveFromResponse(HttpUrl url, List<Cookie> cookies) {
        // OkHttp's Cookie model doesn't preserve every Chromium attribute. Don't reserialize it.
    }

    void save(HttpUrl url, List<String> cookies) {
        for (String header : cookies) manager.setCookie(url.toString(), header);
    }

    void flush() {
        manager.flush();
    }

    void clear() {
        manager.removeAllCookies(null);
        manager.flush();
    }
}
