package com.openchamber.app;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.view.View;

/**
 * Full-screen host for the isolated sign-in WebView. A Dialog measures its content instead of
 * the window on some devices, which collapsed the page to zero height; an activity window
 * always hands the content the full screen and resizes it for the IME.
 */
public final class ProxyLoginActivity extends Activity {
    private static ProxyLoginWindow pending;
    private ProxyLoginWindow window;

    static boolean open(Activity host, ProxyLoginWindow window) {
        if (pending != null) return false;
        pending = window;
        try {
            host.startActivity(new Intent(host, ProxyLoginActivity.class));
            return true;
        } catch (RuntimeException unavailable) {
            pending = null;
            return false;
        }
    }

    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        ProxyLoginWindow current = pending;
        pending = null;
        if (current == null) { finish(); return; }
        window = current;
        View root = window.build(this);
        if (root == null) { finish(); return; }
        setContentView(root);
        window.start();
    }

    @Override public void onBackPressed() {
        if (window != null) window.finish("cancelled");
        else super.onBackPressed();
    }

    @Override protected void onDestroy() {
        if (window != null) window.finish("cancelled");
        super.onDestroy();
    }
}
