package com.openchamber.app;

import android.util.Base64;
import com.getcapacitor.JSObject;
import java.io.IOException;
import java.util.Iterator;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;
import okhttp3.Call;
import okhttp3.HttpUrl;
import okhttp3.MediaType;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import okio.BufferedSink;
import org.json.JSONObject;

/** One live runtime per verified instance. A pull consumes at most one chunk, even on an endless SSE. */
final class ProxyRuntime {
    final String id;
    final String lease = UUID.randomUUID().toString();
    final ProxyLoginChannel.Partition partition;
    private final ConcurrentHashMap<String, Exchange> exchanges = new ConcurrentHashMap<>();
    private final Set<WebSocket> sockets = ConcurrentHashMap.newKeySet();
    volatile boolean expired;
    private volatile boolean closed;

    ProxyRuntime(String id, ProxyLoginChannel.Partition partition) {
        this.id = id;
        this.partition = partition;
    }

    boolean matches(String instance, String visit) {
        return !closed && !partition.retired && id.equals(instance) && lease.equals(visit);
    }

    static RequestBody once(byte[] payload, MediaType type) {
        return new RequestBody() {
            private final AtomicBoolean sent = new AtomicBoolean();
            @Override public boolean isOneShot() { return true; }
            @Override public MediaType contentType() { return type; }
            @Override public long contentLength() { return payload.length; }
            @Override public void writeTo(BufferedSink sink) throws IOException {
                if (!sent.compareAndSet(false, true)) throw new IOException();
                sink.write(payload);
            }
        };
    }

    private static final class Exchange {
        final Call call;
        volatile Response response;
        final AtomicBoolean reading = new AtomicBoolean();
        Exchange(Call call) { this.call = call; }
        void cancel() {
            call.cancel();
            if (response != null) response.close();
        }
    }

    private Request build(JSObject input) throws Exception {
        HttpUrl url = partition.scope.runtime(input.getString("url"));
        if (url == null) throw new IOException("invalid-url");
        String method = input.getString("method", "");
        if (!method.matches("GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS")) throw new IOException("invalid-method");
        if (!url.encodedPath().startsWith(partition.scope.endpoint("/api/").encodedPath())
            && (!method.equals("GET") || url.query() != null)) throw new IOException("invalid-url");
        Request.Builder request = new Request.Builder().url(url);
        JSONObject headers = input.getJSONObject("headers");
        Iterator<String> keys = headers.keys();
        while (keys.hasNext()) {
            String key = keys.next();
            String lower = key.toLowerCase(java.util.Locale.ROOT);
            if (!lower.matches("accept|accept-language|cache-control|content-type|if-.*|last-event-id|range|pragma|ngrok-skip-browser-warning|x-(?:openchamber|opencode)-[a-z0-9-]+")) continue;
            request.header(key, headers.getString(key));
        }
        if (!partition.token.isEmpty()) request.header("Authorization", "Bearer " + partition.token);
        RequestBody body = null;
        if (input.has("body") || !method.matches("GET|HEAD|OPTIONS")) {
            String encoded = input.getString("body", "");
            if (encoded.length() > 32 * 1024 * 1024) throw new IOException("too-large");
            body = once(Base64.decode(encoded, Base64.NO_WRAP), null);
        }
        return request.method(method, body).build();
    }

    void handle(String op, JSObject input, ProxyLoginChannel.Reply reply, Executor workers) throws Exception {
        String transfer = input.getString("transfer", "");
        if (!transfer.matches("[a-z0-9-]{1,64}")) throw new IOException("invalid-transfer");
        if (op.equals("abort")) {
            Exchange exchange = exchanges.remove(transfer);
            if (exchange != null) exchange.cancel();
            reply.send(new JSObject());
            return;
        }
        if (expired) throw new IOException("expired");
        if (op.equals("fetch")) {
            if (exchanges.size() >= 128) throw new IOException("busy");
            Exchange exchange = new Exchange(partition.client.newCall(build(input)));
            if (exchanges.putIfAbsent(transfer, exchange) != null) throw new IOException("duplicate");
            workers.execute(() -> start(transfer, exchange, reply));
        } else if (op.equals("read")) {
            Exchange exchange = exchanges.get(transfer);
            if (exchange == null || exchange.response == null || !exchange.reading.compareAndSet(false, true)) throw new IOException("invalid-transfer");
            workers.execute(() -> read(transfer, exchange, reply));
        } else throw new IOException("invalid-op");
    }

    private void start(String transfer, Exchange exchange, ProxyLoginChannel.Reply reply) {
        try {
            Response response = exchange.call.execute();
            exchange.response = response;
            if (closed || exchanges.get(transfer) != exchange) throw new IOException("closed");
            String location = response.header("Location");
            if (location == null) location = response.header("x-tinyauth-location");
            if (partition.scope.isLoginRedirect(response.request().url(), response.code(), location)) {
                expired = true;
                reply.send(new JSObject().put("expired", true));
                stopTransfers();
                return;
            }
            if (response.isRedirect()) throw new IOException("redirect");
            HttpUrl url = response.request().url();
            boolean session = url.equals(partition.scope.endpoint("/auth/session"));
            if (session || url.equals(partition.scope.endpoint("/health"))) {
                if (!ProxyLoginChannel.mime(response).equals("application/json") || response.header("Content-Disposition") != null) throw new IOException("invalid-response");
                byte[] bytes = ProxyLoginChannel.bounded(response, 524288);
                ProxyEvidence evidence;
                try { evidence = ProxyEvidence.read(new String(bytes, java.nio.charset.StandardCharsets.UTF_8), session ? "session" : "health"); }
                catch (IOException invalid) { throw new IOException("invalid-response"); }
                exchanges.remove(transfer, exchange);
                response.close();
                reply.send(new JSObject().put("status", response.code()).put("json", evidence.safe));
                return;
            }
            JSObject headers = new JSObject();
            for (String key : new String[]{"content-type", "content-length", "content-range", "accept-ranges", "content-disposition",
                "etag", "cache-control", "last-modified", "retry-after", "link", "x-next-cursor", "x-total-count", "x-openchamber-error"}) {
                if (response.header(key) != null) headers.put(key, response.header(key));
            }
            boolean empty = response.request().method().equals("HEAD") || response.code() == 204 || response.code() == 205
                || response.code() == 304 || response.body().contentLength() == 0;
            if (empty) { exchanges.remove(transfer, exchange); response.close(); }
            reply.send(new JSObject().put("status", response.code()).put("headers", headers).put("empty", empty));
        } catch (Exception failed) {
            exchanges.remove(transfer, exchange);
            exchange.cancel();
            reply.fail(ProxyLoginChannel.reason(failed));
        }
    }

    private void read(String transfer, Exchange exchange, ProxyLoginChannel.Reply reply) {
        try {
            byte[] bytes = new byte[64 * 1024];
            int count = exchange.response.body().byteStream().read(bytes);
            if (closed || exchanges.get(transfer) != exchange) throw new IOException("closed");
            if (count < 0) { exchanges.remove(transfer, exchange); exchange.response.close(); }
            exchange.reading.set(false);
            reply.send(new JSObject().put("chunk", count < 0 ? "" : Base64.encodeToString(bytes, 0, count, Base64.NO_WRAP)));
        } catch (Exception failed) {
            exchanges.remove(transfer, exchange);
            exchange.cancel();
            reply.fail(ProxyLoginChannel.reason(failed));
        }
    }

    synchronized WebSocket open(Request request, WebSocketListener listener) throws IOException {
        String raw = request.url().toString();
        HttpUrl target = partition.scope.runtime(raw.startsWith("wss://") ? "https://" + raw.substring(6) : raw);
        if (closed || expired || target == null || !target.encodedPath().startsWith(partition.scope.endpoint("/api/").encodedPath())) throw new IOException("runtime-unavailable");
        Request.Builder handshake = request.newBuilder();
        if (!partition.token.isEmpty()) handshake.header("Authorization", "Bearer " + partition.token);
        WebSocket socket = partition.client.newWebSocket(handshake.build(), listener);
        sockets.add(socket);
        return socket;
    }

    void remove(WebSocket socket) { sockets.remove(socket); }

    private synchronized void stopTransfers() {
        for (Exchange exchange : exchanges.values()) exchange.cancel();
        exchanges.clear();
        for (WebSocket socket : sockets) socket.cancel();
        sockets.clear();
    }

    void close() { closed = true; stopTransfers(); }
}
