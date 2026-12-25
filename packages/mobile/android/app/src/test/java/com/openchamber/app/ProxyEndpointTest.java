package com.openchamber.app;

import static org.junit.Assert.*;
import org.junit.Test;

public class ProxyEndpointTest {
    private static final String APP = "https://app.oc.test:9443/oc";
    private static final String LOGIN = "https://login.oc.test:8443";
    private static final String RETURN = "?redirect_uri=https%3A%2F%2Fapp.oc.test%3A9443%2Foc";
    private final ProxyEndpoint scope = ProxyEndpoint.parse(APP, LOGIN + "/login");

    @Test public void passwordAndTotpFlowsUseTheConfiguredReturnAddress() {
        assertEquals(LOGIN + "/login" + RETURN, scope.entry());
        assertTrue(scope.isLoginFlowPage(scope.entry()));
        assertTrue(scope.isLoginFlowPage(LOGIN + "/totp" + RETURN));
        assertTrue(scope.isLoginFlowPage(LOGIN + "/continue" + RETURN));
        assertTrue(scope.isReturn(APP));
        assertFalse(scope.isLoginFlowPage(APP));
        assertFalse(scope.isReturn(APP + "?next=other"));
        assertFalse(scope.isReturn(APP + "/"));
    }

    @Test public void rejectsAmbiguousOrUntrustedMainDocuments() {
        for (String url : new String[]{LOGIN + "/totp", LOGIN + "/continue?redirect_uri=", LOGIN + "/other" + RETURN,
            LOGIN + "/totp" + RETURN + "&redirect_uri=" + APP, LOGIN + "/totp" + RETURN + "#ignored",
            LOGIN + "/continue" + RETURN.replace("9443", "9444"), LOGIN + "/continue" + RETURN.replace("app.", "other."),
            LOGIN + "/continue" + RETURN.replace("https", "http"), LOGIN + "/continue" + RETURN + "suffix",
            LOGIN.replace("8443", "8444") + "/totp" + RETURN, LOGIN + "/totp/" + RETURN}) {
            assertFalse(url, scope.isLoginFlowPage(url));
        }
    }

    @Test public void separatesProbeRedirectsAndBusinessRequests() {
        assertTrue(scope.isLoginRedirect(scope.endpoint("/health"), 302, LOGIN + "/login" + RETURN + "%2Fhealth"));
        assertFalse(scope.isLoginRedirect(scope.endpoint("/health"), 302, LOGIN + "/login" + RETURN + "%2Fother"));
        assertNotNull(scope.runtime(APP + "/api/terminal/ws?directory=%2Fwork"));
        assertNull(scope.runtime(APP + "/api/client-auth/pairing/redeem"));
        assertNull(scope.runtime(APP + "/api/%2e%2e/login"));
        assertNull(scope.runtime(LOGIN + "/api/user/login"));
    }

    @Test public void acceptsSameHostLoginAndRelativeRedirects() {
        ProxyEndpoint same = ProxyEndpoint.parse("https://oc.test", "https://oc.test/login");
        assertNotNull(same);
        assertEquals("https://oc.test/login?redirect_uri=https%3A%2F%2Foc.test%2F", same.entry());
        assertTrue(same.isLoginFlowPage(same.entry()));
        assertTrue(same.isLoginFlowPage("https://oc.test/login?redirect_uri=https%3A%2F%2Foc.test"));
        assertTrue(same.isLoginFlowPage("https://oc.test/totp?redirect_uri=https%3A%2F%2Foc.test"));
        assertTrue(same.isLoginRedirect(same.endpoint("/health"), 302, "/login?redirect_uri=https%3A%2F%2Foc.test"));
        assertTrue(same.isLoginRedirect(same.endpoint("/health"), 302, "/login?redirect_uri=https%3A%2F%2Foc.test%2Fhealth"));
        assertTrue(same.isLoginRedirect(same.endpoint("/health"), 302, "https://oc.test/login?redirect_uri=https%3A%2F%2Foc.test"));
        assertFalse(same.isLoginRedirect(same.endpoint("/health"), 302, "/login?redirect_uri=https%3A%2F%2Fevil.test"));
        assertFalse(same.isLoginRedirect(same.endpoint("/health"), 302, "https://evil.test/login?redirect_uri=https%3A%2F%2Foc.test"));
        assertFalse(same.isLoginRedirect(same.endpoint("/health"), 302, "/login?redirect_uri=https%3A%2F%2Foc.test%2Fother"));
        assertFalse(scope.isLoginRedirect(scope.endpoint("/health"), 302, "/login?redirect_uri=https%3A%2F%2Fapp.oc.test%3A9443%2Foc"));
        assertNull(ProxyEndpoint.parse("https://oc.test", "https://oc.test/"));
        assertNull(ProxyEndpoint.parse("https://oc.test", "https://oc.test/totp"));
        assertNull(ProxyEndpoint.parse("https://oc.test", "https://oc.test/continue"));
    }

    @Test public void acceptsExplicitCrossSiteLoginWithoutPublicSuffix() {
        ProxyEndpoint lan = ProxyEndpoint.parse("https://192.168.1.10:8443/oc", "https://192.168.1.11:8443/login");
        assertNotNull(lan);
        assertTrue(lan.isLoginFlowPage(lan.entry()));
        assertNotNull(lan.runtime("https://192.168.1.10:8443/oc/api/terminal/ws"));
        assertNull(lan.runtime("https://192.168.1.11:8443/api/user/login"));
    }

    @Test public void acceptsForwardAuthChallengesFromTinyauth() {
        String challenge = LOGIN + "/login" + RETURN + "%2Fhealth&login_for=app";
        assertTrue(scope.isLoginRedirect(scope.endpoint("/health"), 302, challenge));
        assertTrue(scope.isLoginRedirect(scope.endpoint("/health"), 401, challenge));
        assertTrue(scope.isLoginRedirect(scope.endpoint("/health"), 403, challenge));
        assertTrue(scope.isLoginRedirect(scope.endpoint("/health"), 401, LOGIN + "/login" + RETURN + "&login_for=app"));
        assertTrue(scope.isLoginRedirect(scope.endpoint("/health"), 401, LOGIN + "/login"));
        assertTrue(scope.isLoginFlowPage(LOGIN + "/continue" + RETURN + "&login_for=app"));
        assertTrue(scope.isLoginFlowPage(LOGIN + "/totp" + RETURN + "&login_for=app"));
        for (String location : new String[]{
            LOGIN + "/login?redirect_uri=https%3A%2F%2Fevil.test%2Fhealth",
            LOGIN + "/login?redirect_uri=https%3A%2F%2Fapp.oc.test%3A9443%2Foc%2Fother",
            LOGIN + "/login?login_for=oidc",
            LOGIN + "/login?login_for=app",
            LOGIN + "/login" + RETURN + "&redirect_uri=https%3A%2F%2Fapp.oc.test%3A9443%2Foc",
            LOGIN + "/login?next=other",
            LOGIN + "/totp" + RETURN,
            LOGIN.replace("8443", "8444") + "/login" + RETURN
        }) {
            assertFalse(location, scope.isLoginRedirect(scope.endpoint("/health"), 401, location));
        }
        assertFalse(scope.isLoginRedirect(scope.endpoint("/health"), 200, LOGIN + "/login" + RETURN));
        assertFalse(scope.isLoginRedirect(scope.endpoint("/health"), 401, null));
        assertFalse(scope.isLoginFlowPage(LOGIN + "/continue" + RETURN + "&login_for=oidc"));
        assertFalse(scope.isLoginFlowPage(LOGIN + "/continue" + RETURN + "&login_for=app&login_for=app"));
    }
}
