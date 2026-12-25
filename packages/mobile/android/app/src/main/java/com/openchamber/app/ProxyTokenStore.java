package com.openchamber.app;

import android.content.Context;
import android.util.Base64;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Client bearer tokens stay encrypted under an Android Keystore key and inside the native app. */
final class ProxyTokenStore {
    private static final String KEYSTORE = "AndroidKeyStore";
    private static final String PREFIX = "openchamber.proxy.token.";
    private static final String PREFS = "openchamber.proxy-auth";
    private ProxyTokenStore() {}

    private static SecretKey key(String digest) throws Exception {
        KeyStore store = KeyStore.getInstance(KEYSTORE);
        store.load(null);
        String alias = PREFIX + digest;
        if (store.containsAlias(alias)) return (SecretKey) store.getKey(alias, null);
        KeyGenerator generator = KeyGenerator.getInstance("AES", KEYSTORE);
        generator.init(new android.security.keystore.KeyGenParameterSpec.Builder(alias,
            android.security.keystore.KeyProperties.PURPOSE_ENCRYPT | android.security.keystore.KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true).build());
        return generator.generateKey();
    }

    static void save(Context context, String digest, String token) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key(digest));
        byte[] iv = cipher.getIV();
        byte[] encrypted = cipher.doFinal(token.getBytes(StandardCharsets.UTF_8));
        byte[] payload = new byte[iv.length + encrypted.length];
        System.arraycopy(iv, 0, payload, 0, iv.length);
        System.arraycopy(encrypted, 0, payload, iv.length, encrypted.length);
        boolean saved = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(PREFIX + digest, Base64.encodeToString(payload, Base64.NO_WRAP)).commit();
        if (!saved) throw new IllegalStateException("Token storage failed");
    }

    static String read(Context context, String digest) throws Exception {
        try {
            String encoded = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(PREFIX + digest, "");
            byte[] payload = Base64.decode(encoded, Base64.NO_WRAP);
            if (encoded.isEmpty()) return "";
            if (payload.length < 29) throw new IllegalStateException();
            byte[] iv = java.util.Arrays.copyOfRange(payload, 0, 12);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key(digest), new GCMParameterSpec(128, iv));
            String token = new String(cipher.doFinal(payload, 12, payload.length - 12), StandardCharsets.UTF_8);
            if (!token.matches("oc_client_[A-Za-z0-9_-]{43}")) throw new IllegalStateException();
            return token;
        } catch (Exception error) { throw new IllegalStateException("Storage unavailable"); }
    }

    static void clear(Context context, String digest) throws Exception {
        if (!context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().remove(PREFIX + digest).commit()) throw new IllegalStateException();
            KeyStore store = KeyStore.getInstance(KEYSTORE);
            store.load(null);
            String alias = PREFIX + digest;
            if (store.containsAlias(alias)) store.deleteEntry(alias);
    }
}
