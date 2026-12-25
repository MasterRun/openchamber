package com.openchamber.app;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.webkit.CookieManager;
import android.webkit.WebResourceResponse;
import android.webkit.WebView;
import androidx.webkit.JavaScriptReplyProxy;
import androidx.webkit.ProfileStore;
import androidx.webkit.WebMessageCompat;
import androidx.webkit.WebViewCompat;
import androidx.webkit.WebViewFeature;
import com.getcapacitor.JSObject;
import com.getcapacitor.PluginCall;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import okhttp3.Call;
import okhttp3.HttpUrl;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import org.json.JSONObject;

/** Like PictureSaveChannel, there is no logged Capacitor call or all-frame JS interface. */
final class ProxyLoginChannel implements WebViewCompat.WebMessageListener {
    private static final String ORIGIN = "https://localhost";
    private final Activity activity;
    private final WebView view;
    private final SharedPreferences bindings;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService workers = Executors.newCachedThreadPool();
    private final boolean multiProfileSupported;
    private final boolean cookieInfoSupported;
    private final String userAgent;
    private final Map<String, Partition> partitions = new HashMap<>();
    private ProxyLoginWindow window;
    private String windowOwner;
    private String sharedProfile;
    private volatile boolean destroyed;
    // Keep the current instance alive until the app adopts the next verified lease.
    private final Map<String, ProxyRuntime> runtimes = new java.util.concurrent.ConcurrentHashMap<>();

    interface Reply {
        void send(JSObject value);
        void fail(String reason);
    }

    private static boolean supported(String feature) {
        try { return WebViewFeature.isFeatureSupported(feature); } catch (RuntimeException unavailable) { return false; }
    }

    static ProxyLoginChannel install(Activity activity, WebView view, String origin) {
        if (!ORIGIN.equals(origin)) return null;
        ProxyLoginChannel channel = new ProxyLoginChannel(activity, view);
        if (supported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
            try { WebViewCompat.addWebMessageListener(view, "ocProxyLogin", Collections.singleton(ORIGIN), channel); }
            catch (RuntimeException ignored) { /* Capacitor ProxyLogin remains available */ }
        }
        return channel;
    }

    private ProxyLoginChannel(Activity activity, WebView view) {
        this.activity = activity;
        this.view = view;
        String agent;
        try { agent = view.getSettings().getUserAgentString(); }
        catch (RuntimeException unavailable) { agent = ""; }
        userAgent = agent == null ? "" : agent;
        bindings = activity.getSharedPreferences("oc_proxy_profiles", Context.MODE_PRIVATE);
        boolean multi = supported(WebViewFeature.MULTI_PROFILE);
        if (multi) {
            // A loaded profile cannot be deleted until the next process. Retired names are never reused.
            try {
                ProfileStore profiles = ProfileStore.getInstance();
                for (String name : profiles.getAllProfileNames()) {
                    if (!name.startsWith("oc_proxy_") || bindings.getAll().containsValue(name)) continue;
                    try { profiles.deleteProfile(name); } catch (IllegalStateException stillLoaded) { /* next launch */ }
                }
            } catch (RuntimeException unavailable) { multi = false; }
        }
        multiProfileSupported = multi;
        cookieInfoSupported = supported(WebViewFeature.GET_COOKIE_INFO);
    }

    static final class Partition {
        final String profile;
        final ProxyEndpoint scope;
        final boolean isolatedProfiles;
        final CookieManager cookies;
        final OkHttpClient client;
        Call pending;
        String next = "health";
        volatile boolean retired;
        volatile String token = "";
        String serverId;

        Partition(String profile, ProxyEndpoint scope, boolean multiProfileSupported, boolean cookieInfoSupported, String userAgent) {
            this.profile = profile;
            this.scope = scope;
            boolean isolated = multiProfileSupported;
            CookieManager manager = null;
            if (isolated) {
                try { manager = ProfileStore.getInstance().getOrCreateProfile(profile).getCookieManager(); }
                catch (RuntimeException unavailable) { isolated = false; }
            }
            if (manager == null) manager = CookieManager.getInstance();
            isolatedProfiles = isolated;
            cookies = manager;
            ProxyBrowserCookies jar = new ProxyBrowserCookies(cookies, cookieInfoSupported);
            OkHttpClient.Builder builder = new OkHttpClient.Builder().cookieJar(jar).followRedirects(false).followSslRedirects(false)
                .retryOnConnectionFailure(false).connectTimeout(10, TimeUnit.SECONDS).readTimeout(60, TimeUnit.SECONDS)
                .addNetworkInterceptor(chain -> {
                    if (retired) throw new IOException();
                    Response response = chain.proceed(chain.request());
                    if (!retired && scope.allowsLoginOrigin(response.request().url().toString())) jar.save(response.request().url(), response.headers("Set-Cookie"));
                    return response;
                });
            // Forward-auth proxies answer browser-like requests with a redirect and
            // API clients with 401 JSON; present the WebView's own identity to them.
            if (!userAgent.isEmpty()) {
                builder.addInterceptor(chain -> chain.proceed(chain.request().newBuilder().header("User-Agent", userAgent).build()));
            }
            client = builder.build();
        }

        WebResourceResponse loginDocument(String url, java.util.function.Consumer<String> settle) {
            // Deliver the trusted HTML only after checking status and MIME. CSP also blocks
            // form POST navigations and cross-origin redirects on scripts and fetches.
            try (Response response = client.newCall(new Request.Builder().url(url).header("Accept", "text/html").build()).execute()) {
                if (response.isRedirect()) {
                    HttpUrl target = ProxyEndpoint.resolved(HttpUrl.parse(url), response.header("Location"));
                    settle.accept(target != null && scope.isReturn(target.toString()) ? "returned" : "blocked");
                    return ProxyLoginWindow.blocked();
                }
                if (response.code() != 200 || !mime(response).equals("text/html") || response.header("Content-Disposition") != null) {
                    settle.accept(response.code() == 200 ? "blocked" : "failed");
                    return ProxyLoginWindow.blocked();
                }
                Map<String, String> headers = new HashMap<>();
                String csp = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                    + "img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-src 'none'; worker-src 'none'; form-action 'none'; base-uri 'none'";
                for (String policy : response.headers("Content-Security-Policy")) csp += ", " + policy;
                headers.put("Content-Security-Policy", csp);
                headers.put("Referrer-Policy", "no-referrer");
                headers.put("Cache-Control", "no-store");
                return new WebResourceResponse("text/html", "UTF-8", 200, "OK", headers,
                    new ByteArrayInputStream(bounded(response, 2 * 1024 * 1024)));
            } catch (Exception unavailable) {
                settle.accept("failed");
                return ProxyLoginWindow.blocked();
            }
        }
    }

    static String mime(Response response) {
        return response.headers("Content-Type").size() == 1
            ? response.header("Content-Type", "").split(";", 2)[0].trim().toLowerCase(java.util.Locale.ROOT) : "";
    }

    static byte[] bounded(Response response, int max) throws IOException {
        if (response.body().contentLength() > max || response.body().source().request(max + 1L)) throw new IOException();
        return response.body().source().readByteArray();
    }

    // Short, secret-free failure reason so the connect form can show where it stopped.
    static String reason(Throwable error) {
        if (error == null) return "unknown";
        String message = error.getMessage();
        if (error.getClass() == IOException.class && message != null && message.matches("[a-z0-9-]{1,48}")) return message;
        if (error instanceof java.net.UnknownHostException) return "dns";
        if (error instanceof java.net.SocketTimeoutException) return "timeout";
        if (error instanceof java.net.ConnectException) return "connect";
        if (error instanceof javax.net.ssl.SSLException) return "tls:" + error.getClass().getSimpleName();
        if (error instanceof java.io.InterruptedIOException) return "timeout";
        if (error instanceof java.net.SocketException) return "net:" + error.getClass().getSimpleName();
        if (error instanceof IOException) return "io:" + error.getClass().getSimpleName();
        return "err:" + error.getClass().getSimpleName();
    }

    // The app keeps its routes in the query string (https://localhost/?session=...).
    private static boolean isLocalApp(String owner) {
        if (owner == null) return false;
        HttpUrl url = HttpUrl.parse(owner);
        return url != null && "https".equals(url.scheme()) && "localhost".equals(url.host()) && url.port() == 443
            && (url.encodedPath().equals("/") || url.encodedPath().equals("/index.html"));
    }

    private Partition acquire(String id, ProxyEndpoint scope) throws Exception {
        if (scope == null) throw new IOException("invalid-endpoint");
        byte[] digest = MessageDigest.getInstance("SHA-256").digest((id + "\n" + scope.base + "\n" + scope.login).getBytes(StandardCharsets.UTF_8));
        String binding = android.util.Base64.encodeToString(digest, android.util.Base64.NO_WRAP);
        String name = bindings.getString("profile:" + id, null);
        if (name == null) {
            name = "oc_proxy_" + UUID.randomUUID();
            if (!bindings.edit().putString("profile:" + id, name).putString("binding:" + id, binding).commit()) throw new IOException("storage");
        } else if (!binding.equals(bindings.getString("binding:" + id, null))) {
            // A stale binding must not permanently block reconnecting. Retire the old
            // profile and start with a fresh one, matching iOS's recovery behavior.
            clear(id);
            name = "oc_proxy_" + UUID.randomUUID();
            if (!bindings.edit().putString("profile:" + id, name).putString("binding:" + id, binding).commit()) throw new IOException("storage");
        }
        if (!partitions.containsKey(id)) partitions.put(id, new Partition(name, scope, multiProfileSupported, cookieInfoSupported, userAgent));
        return partitions.get(id);
    }

    final class PeerReply implements Reply {
        final JavaScriptReplyProxy peer;
        final String key;
        PeerReply(JavaScriptReplyProxy peer, String key) { this.peer = peer; this.key = key; }
        @Override public void send(JSObject value) {
            JSObject answer = new JSObject().put("key", key);
            if (value != null) answer.put("result", value);
            main.post(() -> {
                if (!destroyed) peer.postMessage(answer.toString());
            });
        }
        @Override public void fail(String reason) {
            JSObject answer = new JSObject().put("key", key).put("error", reason == null ? "unknown" : reason);
            main.post(() -> {
                if (!destroyed) peer.postMessage(answer.toString());
            });
        }
    }

    final class PluginReply implements Reply {
        final PluginCall call;
        volatile boolean done;
        PluginReply(PluginCall call) { this.call = call; }
        @Override public void send(JSObject value) {
            if (done) return;
            done = true;
            main.post(() -> {
                if (value == null) call.reject("unknown", "PROXY");
                else call.resolve(value);
            });
        }
        @Override public void fail(String reason) {
            if (done) return;
            done = true;
            String code = reason == null ? "unknown" : reason;
            main.post(() -> call.reject(code, "PROXY"));
        }
    }

    @Override public void onPostMessage(WebView view, WebMessageCompat message, Uri origin, boolean mainFrame, JavaScriptReplyProxy peer) {
        if (destroyed || !mainFrame || origin == null || !ORIGIN.equals(origin.toString())
            || message.getType() != WebMessageCompat.TYPE_STRING) return;
        Reply reply = null;
        try {
            JSObject input = new JSObject(message.getData());
            String key = input.getString("key", "");
            if (!key.matches("[a-z0-9-]{1,64}")) return;
            reply = new PeerReply(peer, key);
            if (!isLocalApp(view.getUrl())) throw new IOException("untrusted-page");
            handle(input, reply);
        } catch (Exception invalid) { if (reply != null) reply.fail(reason(invalid)); }
    }

    // Capacitor ProxyLogin plugin fallback for WebViews without WEB_MESSAGE_LISTENER.
    void pluginCall(PluginCall call, String op) {
        PluginReply reply = new PluginReply(call);
        main.post(() -> {
            try {
                if (destroyed || !isLocalApp(view.getUrl())) throw new IOException("untrusted-page");
                JSObject data = call.getData();
                if (data == null) throw new IOException("invalid-request");
                JSObject input = new JSObject();
                Iterator<String> keys = data.keys();
                while (keys.hasNext()) {
                    String name = keys.next();
                    input.put(name, data.opt(name));
                }
                input.put("op", op);
                if (op.equals("fetch") || op.equals("read") || op.equals("abort")) {
                    String transfer = input.getString("id", "");
                    if (!transfer.matches("[a-z0-9-]{1,64}")) throw new IOException("invalid-transfer");
                    input.put("transfer", transfer);
                }
                handle(input, reply);
            } catch (Exception invalid) { reply.fail(reason(invalid)); }
        });
    }

    private void handle(JSObject input, Reply reply) throws Exception {
        String id = input.getString("instanceId", "");
        if (!id.matches("[A-Za-z0-9_.:-]{1,256}")) throw new IOException("invalid-instance");
        String op = input.getString("op", "");
        if (op.equals("clear") || op.equals("cancel")) {
            cancel(id);
            if (op.equals("clear")) clear(id);
            reply.send(new JSObject());
            return;
        }
        if (op.equals("request") || op.equals("open")) {
            boolean open = op.equals("open");
            Partition p = acquire(id, ProxyEndpoint.parse(input.getString(open ? "returnUrl" : "baseUrl"), input.getString("loginUrl")));
            if (p.pending != null || window != null || p.retired) throw new IOException("busy");
            if (open) {
                if (activity.isFinishing() || activity.isDestroyed() || !activity.hasWindowFocus()) throw new IOException("background");
                p.next = "health";
                windowOwner = id;
                window = new ProxyLoginWindow(p, status -> {
                    window = null;
                    windowOwner = null;
                    reply.send(new JSObject().put("status", status));
                });
                if (!ProxyLoginActivity.open(activity, window)) window.finish("failed");
            } else probe(id, p, input, reply);
            return;
        }
        ProxyRuntime active = runtimes.get(id);
        if (active == null || !active.matches(id, input.getString("lease"))) throw new IOException("runtime-unavailable");
        if (op.equals("release")) {
            active.close();
            runtimes.remove(id, active);
            reply.send(new JSObject());
        } else active.handle(op, input, reply, workers);
    }

    private void cancel(String id) {
        if (id.equals(windowOwner)) window.finish("cancelled");
        Partition p = partitions.get(id);
        if (p == null) return;
        p.next = "health";
        if (p.pending != null) p.pending.cancel();
        p.pending = null;
    }

    private void clear(String id) throws Exception {
        ProxyRuntime runtime = runtimes.remove(id);
        if (runtime != null) runtime.close();
        String name = bindings.getString("profile:" + id, null);
        if (name == null) return;
        Partition p = partitions.get(id);
        if (p != null) { p.retired = true; p.token = ""; p.client.dispatcher().cancelAll(); }
        ProxyTokenStore.clear(activity, name);
        if (!bindings.edit().remove("profile:" + id).remove("binding:" + id).commit()) throw new IOException("storage");
        partitions.remove(id);
        if (p != null) {
            p.cookies.removeAllCookies(ignored -> p.cookies.flush());
        } else if (multiProfileSupported) {
            try { ProfileStore.getInstance().deleteProfile(name); } catch (IllegalStateException loaded) { /* retired */ }
        } else {
            CookieManager.getInstance().removeAllCookies(ignored -> CookieManager.getInstance().flush());
        }
    }

    private void probe(String id, Partition p, JSObject input, Reply reply) throws Exception {
        String phase = input.getString("phase", "");
        boolean health = phase.equals("health");
        boolean writing = phase.equals("password");
        if (!health && !phase.equals(p.next)) throw new IOException("phase");
        p.next = "health";
        HttpUrl endpoint = p.scope.endpoint(health ? "/health" : "/auth/session");
        Request.Builder request = new Request.Builder().url(endpoint).header("Accept", "application/json").header("Cache-Control", "no-store");
        if (writing) {
            JSONObject body = input.getJSONObject("body");
            if (!(body.opt("password") instanceof String password) || password.isEmpty() || password.length() > 8192) throw new IOException("invalid-password");
            JSObject post = new JSObject().put("password", password).put("trustDevice", true).put("issueClientToken", true)
                .put("clientLabel", "OpenChamber Mobile").put("clientKind", "mobile").put("devicePlatform", "android")
                .put("dedupeKey", "mobile:" + p.profile);
            request.post(ProxyRuntime.once(post.toString().getBytes(StandardCharsets.UTF_8), MediaType.get("application/json")));
        } else if (!health) {
            p.token = ProxyTokenStore.read(activity, p.profile);
            if (!p.token.isEmpty()) request.header("Authorization", "Bearer " + p.token);
        }
        Call call = p.client.newCall(request.build());
        call.timeout().timeout(14, TimeUnit.SECONDS);
        p.pending = call;
        workers.execute(() -> {
            try (Response response = call.execute()) {
                JSObject result = new JSObject().put("url", endpoint.toString()).put("status", response.code());
                String location = response.header("Location");
                if (location == null) location = response.header("x-tinyauth-location");
                if (p.scope.isLoginRedirect(endpoint, response.code(), location)) result.put("location", p.scope.login.toString());
                ProxyEvidence evidence = null;
                if (!result.has("location") && mime(response).equals("application/json") && response.header("Content-Disposition") == null && !response.isRedirect()) {
                    try { evidence = ProxyEvidence.read(new String(bounded(response, 524288), StandardCharsets.UTF_8), phase); }
                    catch (IOException invalid) { throw new IOException("invalid-response-" + response.code()); }
                    result.put("contentType", "application/json").put("json", evidence.safe);
                }
                ProxyEvidence answer = evidence;
                main.post(() -> {
                    if (destroyed || p.pending != call || p.retired) { reply.fail("cancelled"); return; }
                    p.pending = null;
                    try {
                        if (answer != null) advance(id, p, input, phase, result, answer);
                        reply.send(result);
                    } catch (Exception invalid) { reply.fail(reason(invalid)); }
                });
            } catch (Exception failed) {
                main.post(() -> {
                    if (p.pending == call) p.pending = null;
                    reply.fail(reason(failed));
                });
            }
        });
    }

    private void advance(String id, Partition p, JSObject input, String phase, JSObject result, ProxyEvidence answer) throws Exception {
        int code = result.getInt("status");
        if (phase.equals("health")) {
            String serverId = answer.safe.getString("serverId");
            String expected = input.getString("expectedServerId", p.serverId);
            if (code == 200 && answer.safe.has("status") && answer.safe.has("runtime") && answer.safe.has("openchamberVersion")
                && (expected == null || expected.equals(serverId)) && (p.serverId == null || p.serverId.equals(serverId))) {
                p.serverId = serverId;
                p.next = "session";
            }
        } else if (phase.equals("password")) {
            if (code == 200 && answer.success() && answer.issued != null) {
                ProxyTokenStore.save(activity, p.profile, answer.issued);
                p.next = "session";
            }
        } else if (answer.passwordRequired(code)) {
            ProxyRuntime previous = runtimes.remove(id);
            if (previous != null) previous.close();
            p.next = "password";
        } else if (code == 200 && answer.success() && (("client".equals(answer.safe.getString("scope")) && !p.token.isEmpty())
            || (!answer.safe.has("scope") && answer.safe.optBoolean("disabled")))) {
            ProxyRuntime runtime = runtimes.get(id);
            if (runtime == null || runtime.partition != p || runtime.expired) {
                if (runtime != null) runtime.close();
                runtime = new ProxyRuntime(id, p);
                runtimes.put(id, runtime);
            }
            result.put("runtimeReady", true).put("lease", runtime.lease);
        }
    }

    ProxyRuntime socketRuntime(String id, String lease) throws IOException {
        ProxyRuntime current = runtimes.get(id);
        if (current == null || !current.matches(id, lease) || current.expired) throw new IOException("runtime-unavailable");
        return current;
    }

    void destroy() {
        destroyed = true;
        if (window != null) window.finish("cancelled");
        for (ProxyRuntime runtime : runtimes.values()) runtime.close();
        runtimes.clear();
        for (Partition p : partitions.values()) {
            p.retired = true;
            if (p.pending != null) p.pending.cancel();
            p.client.dispatcher().cancelAll();
        }
        workers.shutdownNow();
    }
}
