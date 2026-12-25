package com.openchamber.app;

import android.app.Activity;
import android.content.Context;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.StateListDrawable;
import android.net.http.SslError;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.view.inputmethod.InputMethodManager;
import android.webkit.ClientCertRequest;
import android.webkit.HttpAuthHandler;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.SslErrorHandler;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;
import androidx.annotation.RequiresApi;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.core.view.WindowInsetsControllerCompat;
import androidx.webkit.WebViewCompat;

/** No bridge, permissions, external intents, account provider popups or business documents. */
final class ProxyLoginWindow extends WebViewClient {
    interface Outcome { void finish(String status); }
    private final ProxyLoginChannel.Partition partition;
    private final Outcome outcome;
    private Activity host;
    private WebView page;
    private LinearLayout errorPanel;
    private TextView errorTitle;
    private TextView errorMessage;
    private boolean night;
    private int background;
    private int titleColor;
    private int muted;
    private int accent;
    private volatile boolean finished;

    ProxyLoginWindow(ProxyLoginChannel.Partition partition, Outcome outcome) {
        this.partition = partition;
        this.outcome = outcome;
    }

    private int dp(int value) {
        return Math.round(TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP, value, host.getResources().getDisplayMetrics()));
    }

    private static StateListDrawable pressable(int pressedColor, float radius) {
        GradientDrawable normal = new GradientDrawable();
        normal.setColor(Color.TRANSPARENT);
        normal.setCornerRadius(radius);
        GradientDrawable pressed = new GradientDrawable();
        pressed.setColor(pressedColor);
        pressed.setCornerRadius(radius);
        StateListDrawable states = new StateListDrawable();
        states.addState(new int[]{android.R.attr.state_pressed}, pressed);
        states.addState(new int[0], normal);
        return states;
    }

    private TextView pill(int label, int textColor, boolean filled) {
        TextView button = new TextView(host);
        button.setText(label);
        button.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        button.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        button.setTextColor(filled ? (night ? 0xFF0B1B33 : 0xFFFFFFFF) : textColor);
        button.setGravity(Gravity.CENTER);
        button.setMinHeight(dp(44));
        button.setMinWidth(dp(112));
        button.setPadding(dp(20), dp(10), dp(20), dp(10));
        GradientDrawable shape = new GradientDrawable();
        shape.setCornerRadius(dp(12));
        if (filled) {
            shape.setColor(accent);
        } else {
            shape.setColor(Color.TRANSPARENT);
            shape.setStroke(Math.max(1, dp(1)), night ? 0xFF3A3F46 : 0xFFD1D5DB);
        }
        button.setBackground(shape);
        return button;
    }

    View build(Activity activity) {
        host = activity;
        night = (activity.getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)
            == Configuration.UI_MODE_NIGHT_YES;
        background = night ? 0xFF111214 : 0xFFFFFFFF;
        int surface = night ? 0xFF17191C : 0xFFFFFFFF;
        int divider = night ? 0xFF262A2F : 0xFFE5E7EB;
        titleColor = night ? 0xFFF3F4F6 : 0xFF111827;
        muted = night ? 0xFF9CA3AF : 0xFF6B7280;
        accent = night ? 0xFF8AB4F8 : 0xFF2563EB;

        page = new WebView(activity);
        page.setBackgroundColor(background);
        if (partition.isolatedProfiles) {
            try { WebViewCompat.setProfile(page, partition.profile); }
            catch (RuntimeException unavailable) { finish("failed"); return null; }
        }
        partition.cookies.setAcceptThirdPartyCookies(page, false);
        WebSettings settings = page.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
        settings.setGeolocationEnabled(false);
        settings.setSupportMultipleWindows(false);
        settings.setJavaScriptCanOpenWindowsAutomatically(false);
        if (android.os.Build.VERSION.SDK_INT >= 26) {
            page.setImportantForAutofill(WebView.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        }
        page.setFocusable(true);
        page.setFocusableInTouchMode(true);
        page.setWebViewClient(this);
        page.setWebChromeClient(new WebChromeClient() {
            @Override public boolean onConsoleMessage(android.webkit.ConsoleMessage message) { return true; }
        });
        page.setDownloadListener((url, agent, disposition, mime, length) -> showBlocked());

        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(background);

        LinearLayout header = new LinearLayout(activity);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setBackgroundColor(surface);
        header.setPadding(dp(20), dp(8), dp(8), dp(8));

        LinearLayout titles = new LinearLayout(activity);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView title = new TextView(activity);
        title.setText(R.string.proxy_login_title);
        title.setTextColor(titleColor);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        title.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        title.setSingleLine(true);
        titles.addView(title);

        TextView hostName = new TextView(activity);
        hostName.setText(partition.scope.login.host());
        hostName.setTextColor(muted);
        hostName.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        hostName.setSingleLine(true);
        hostName.setEllipsize(TextUtils.TruncateAt.END);
        titles.addView(hostName);
        header.addView(titles);

        TextView close = new TextView(activity);
        close.setText(R.string.proxy_login_close);
        close.setTextColor(accent);
        close.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        close.setGravity(Gravity.CENTER);
        close.setMinWidth(dp(64));
        close.setMinHeight(dp(48));
        close.setPadding(dp(16), dp(8), dp(16), dp(8));
        close.setBackground(pressable(night ? 0x1FFFFFFF : 0x14000000, dp(12)));
        close.setOnClickListener(ignored -> finish("cancelled"));
        header.addView(close);

        root.addView(header, new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        View line = new View(activity);
        line.setBackgroundColor(divider);
        root.addView(line, new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, Math.max(1, dp(1))));

        // A FrameLayout over the WebView keeps the error panel exactly on top of the page; the
        // activity window measures the content with EXACTLY specs, so the weight always fills
        // the space below the header (a Dialog measured its content and collapsed the page).
        FrameLayout content = new FrameLayout(activity);
        content.addView(page, new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        content.addView(buildError(activity), new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        root.addView(content, new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        Window window = activity.getWindow();
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
        WindowInsetsControllerCompat bars = WindowCompat.getInsetsController(window, window.getDecorView());
        bars.setAppearanceLightStatusBars(!night);
        bars.setAppearanceLightNavigationBars(!night);
        if (android.os.Build.VERSION.SDK_INT >= 30) {
            window.setStatusBarColor(Color.TRANSPARENT);
            window.setNavigationBarColor(Color.TRANSPARENT);
            WindowCompat.setDecorFitsSystemWindows(window, false);
            ViewCompat.setOnApplyWindowInsetsListener(root, (view, insets) -> {
                Insets safe = insets.getInsets(WindowInsetsCompat.Type.systemBars() | WindowInsetsCompat.Type.displayCutout());
                Insets ime = insets.getInsets(WindowInsetsCompat.Type.ime());
                boolean keyboard = insets.isVisible(WindowInsetsCompat.Type.ime());
                view.setPadding(safe.left, safe.top, safe.right, keyboard ? Math.max(safe.bottom, ime.bottom) : safe.bottom);
                // The padded root already shrank the WebView above the IME; zero the child insets
                // so Chromium does not shrink its viewport a second time.
                return new WindowInsetsCompat.Builder(insets)
                    .setInsets(WindowInsetsCompat.Type.systemBars() | WindowInsetsCompat.Type.displayCutout(), Insets.NONE)
                    .setInsets(WindowInsetsCompat.Type.ime(), Insets.NONE)
                    .build();
            });
        } else {
            window.setStatusBarColor(surface);
            window.setNavigationBarColor(background);
        }
        return root;
    }

    private View buildError(Activity activity) {
        errorPanel = new LinearLayout(activity);
        errorPanel.setOrientation(LinearLayout.VERTICAL);
        errorPanel.setGravity(Gravity.CENTER);
        errorPanel.setBackgroundColor(background);
        errorPanel.setPadding(dp(32), dp(24), dp(32), dp(24));
        errorPanel.setVisibility(View.GONE);

        errorTitle = new TextView(activity);
        errorTitle.setTextColor(titleColor);
        errorTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        errorTitle.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        errorTitle.setGravity(Gravity.CENTER);
        errorPanel.addView(errorTitle);

        errorMessage = new TextView(activity);
        errorMessage.setTextColor(muted);
        errorMessage.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        errorMessage.setGravity(Gravity.CENTER);
        errorMessage.setLineSpacing(dp(4), 1f);
        LinearLayout.LayoutParams message = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        message.topMargin = dp(10);
        errorPanel.addView(errorMessage, message);

        LinearLayout actions = new LinearLayout(activity);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        actions.setGravity(Gravity.CENTER);
        TextView close = pill(R.string.proxy_login_close, titleColor, false);
        close.setOnClickListener(ignored -> finish("cancelled"));
        TextView retry = pill(R.string.proxy_login_retry, titleColor, true);
        retry.setOnClickListener(ignored -> retry());
        LinearLayout.LayoutParams closeParams = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        closeParams.rightMargin = dp(12);
        actions.addView(close, closeParams);
        actions.addView(retry);
        LinearLayout.LayoutParams actionParams = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        actionParams.topMargin = dp(24);
        errorPanel.addView(actions, actionParams);
        return errorPanel;
    }

    void start() {
        if (finished || page == null) return;
        page.requestFocus();
        page.loadUrl(partition.scope.entry());
    }

    private void showError(int message) {
        if (finished || errorPanel == null) return;
        errorTitle.setText(R.string.proxy_login_error_title);
        errorMessage.setText(message);
        errorPanel.setVisibility(View.VISIBLE);
        page.setVisibility(View.INVISIBLE);
    }

    private void showFailed() { showError(R.string.proxy_login_error_failed); }
    private void showBlocked() { showError(R.string.proxy_login_error_blocked); }
    private void showSsl() { showError(R.string.proxy_login_error_ssl); }

    private void retry() {
        if (finished || page == null) return;
        errorPanel.setVisibility(View.GONE);
        page.setVisibility(View.VISIBLE);
        page.loadUrl(partition.scope.entry());
    }

    private void settle(String kind) {
        if ("returned".equals(kind)) finish("returned");
        else if ("blocked".equals(kind)) showBlocked();
        else showFailed();
    }

    void finish(String status) {
        if (finished) return;
        finished = true;
        if (host != null) {
            InputMethodManager imm = (InputMethodManager) host.getSystemService(Context.INPUT_METHOD_SERVICE);
            if (imm != null && page != null) imm.hideSoftInputFromWindow(page.getWindowToken(), 0);
        }
        if (page != null) {
            page.stopLoading();
            if (page.getParent() instanceof ViewGroup parent) parent.removeView(page);
            page.destroy();
            page = null;
        }
        if (host != null && !host.isFinishing()) host.finish();
        outcome.finish(status);
    }

    @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
        String url = request.getUrl().toString();
        if (!request.isForMainFrame()) return true;
        if (request.getMethod().equals("GET") && partition.scope.isLoginFlowPage(url)) return false;
        if (request.getMethod().equals("GET") && partition.scope.isReturn(url)) {
            view.post(() -> finish("returned"));
            return true;
        }
        view.post(this::showBlocked);
        return true;
    }

    @Override public void onPageStarted(WebView view, String url, Bitmap favicon) {
        if (!partition.scope.isLoginFlowPage(url) && !partition.scope.isReturn(url)) {
            view.post(this::showBlocked);
        }
    }

    @Override public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
        String url = request.getUrl().toString();
        if (finished) return blocked();
        // Android skips shouldOverrideUrlLoading for POST. Refuse it for main documents too.
        if (!request.isForMainFrame() && partition.scope.allowsLoginOrigin(url)) return null;
        if (request.isForMainFrame() && request.getMethod().equals("GET")) {
            if (partition.scope.isLoginFlowPage(url)) {
                return partition.loginDocument(url, kind -> view.post(() -> settle(kind)));
            }
            if (partition.scope.isReturn(url)) {
                view.post(() -> finish("returned"));
                return blocked();
            }
        }
        if (request.isForMainFrame()) view.post(this::showBlocked);
        return blocked();
    }

    static WebResourceResponse blocked() {
        return new WebResourceResponse("text/plain", "UTF-8", 403, "Forbidden",
            java.util.Collections.emptyMap(), new java.io.ByteArrayInputStream(new byte[0]));
    }

    @Override public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
        handler.cancel();
        view.post(this::showSsl);
    }

    @Override public void onReceivedHttpAuthRequest(WebView view, HttpAuthHandler handler, String host, String realm) {
        handler.cancel();
    }

    @Override public void onReceivedClientCertRequest(WebView view, ClientCertRequest request) {
        request.cancel();
    }

    @Override public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
        if (request.isForMainFrame()) view.post(this::showFailed);
    }

    @RequiresApi(26)
    @Override public boolean onRenderProcessGone(WebView view, RenderProcessGoneDetail detail) {
        finish("failed");
        return true;
    }
}
