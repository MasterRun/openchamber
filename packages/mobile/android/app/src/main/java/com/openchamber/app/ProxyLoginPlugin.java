package com.openchamber.app;

import android.app.Activity;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

/** Capacitor fallback for WebViews that do not support WEB_MESSAGE_LISTENER. */
@CapacitorPlugin(name = "ProxyLogin")
public class ProxyLoginPlugin extends Plugin {
    private void dispatch(PluginCall call, String op) {
        Activity activity = getActivity();
        ProxyLoginChannel channel = activity instanceof MainActivity ? ((MainActivity) activity).proxyLogin : null;
        if (channel == null) {
            call.reject("Unavailable", "UNAVAILABLE");
            return;
        }
        channel.pluginCall(call, op);
    }

    @PluginMethod public void open(PluginCall call) { dispatch(call, "open"); }
    @PluginMethod public void request(PluginCall call) { dispatch(call, "request"); }
    @PluginMethod public void cancel(PluginCall call) { dispatch(call, "cancel"); }
    @PluginMethod public void clear(PluginCall call) { dispatch(call, "clear"); }
    @PluginMethod public void send(PluginCall call) { dispatch(call, "fetch"); }
    @PluginMethod public void read(PluginCall call) { dispatch(call, "read"); }
    @PluginMethod public void stop(PluginCall call) { dispatch(call, "abort"); }
    @PluginMethod public void releaseRuntime(PluginCall call) { dispatch(call, "release"); }
}
