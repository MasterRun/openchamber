package com.openchamber.app;

import android.util.JsonReader;
import android.util.JsonToken;
import com.getcapacitor.JSObject;
import java.io.IOException;
import java.io.StringReader;
import java.util.HashSet;
import java.util.Set;

/** Only the fields needed by the shared classifier may cross the message channel. */
final class ProxyEvidence {
    final JSObject safe = new JSObject();
    String issued;

    static ProxyEvidence read(String text, String phase) throws IOException {
        ProxyEvidence result = new ProxyEvidence();
        Set<String> names = new HashSet<>();
        try (JsonReader json = new JsonReader(new StringReader(text))) {
            json.beginObject();
            while (json.hasNext()) {
                String name = json.nextName();
                if (!names.add(name)) throw new IOException();
                if (phase.equals("health")) {
                    switch (name) {
                        case "status", "serverId", "runtime", "openchamberVersion" -> {
                            if (json.peek() == JsonToken.STRING) {
                                String value = json.nextString();
                                if (value.matches("[A-Za-z0-9._:+-]{1,128}")
                                    && (!name.equals("status") || value.equals("ok"))) result.safe.put(name, value);
                            } else {
                                json.skipValue();
                            }
                        }
                        case "openCodeRunning", "isOpenCodeReady" -> {
                            if (json.peek() == JsonToken.BOOLEAN) result.safe.put(name, json.nextBoolean());
                            else json.skipValue();
                        }
                        case "opencodeBinarySource" -> {
                            if (json.peek() != JsonToken.STRING) json.skipValue();
                            else if (json.nextString().equals("shared-service")) result.safe.put(name, "shared-service");
                        }
                        default -> json.skipValue();
                    }
                } else {
                    switch (name) {
                        case "authenticated", "locked", "tunnelLocked", "clientAuthRequired", "disabled" -> {
                            if (json.peek() != JsonToken.BOOLEAN) throw new IOException();
                            result.safe.put(name, json.nextBoolean());
                        }
                        case "scope" -> result.safe.put(name, string(json).equals("client") ? "client" : "other");
                        case "error" -> result.safe.put(name, string(json).equals("Invalid credentials") ? "Invalid credentials" : "other");
                        case "clientToken" -> {
                            if (!phase.equals("password")) throw new IOException();
                            result.issued = string(json);
                            if (!result.issued.matches("oc_client_[A-Za-z0-9_-]{43}")) throw new IOException();
                        }
                        default -> json.skipValue();
                    }
                }
            }
            json.endObject();
            if (json.peek() != JsonToken.END_DOCUMENT) throw new IOException();
        }
        return result;
    }

    private static String string(JsonReader reader) throws IOException {
        if (reader.peek() != JsonToken.STRING) throw new IOException();
        return reader.nextString();
    }

    boolean success() {
        return Boolean.TRUE.equals(safe.opt("authenticated")) && !safe.has("error") && !safe.optBoolean("locked")
            && !safe.optBoolean("tunnelLocked") && !safe.optBoolean("clientAuthRequired");
    }

    boolean passwordRequired(int code) {
        return !safe.optBoolean("tunnelLocked") && !safe.has("scope") && !safe.has("error")
            && ((code == 401 && Boolean.FALSE.equals(safe.opt("authenticated")) && safe.optBoolean("locked"))
                || (code == 200 && success() && !safe.optBoolean("disabled")));
    }
}
