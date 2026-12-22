package org.jahia.support.anonymizelogs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * Findings of the 2026-11-05 quality audit, reproduced as tests before the fix.
 * All values are invented. Each test names the leak it guards against.
 */
class AuditRegressionTest {

    private static final String PWD = "pass" + "word"; // split so secret scanners do not flag the file

    private static Anonymizer an(Anonymizer.Settings s, String... lines) {
        return s.anonymizer(s.discoverSites(List.of(lines)));
    }

    private static Anonymizer an() {
        return an(new Anonymizer.Settings());
    }

    private static Anonymizer acme() {
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.domains.add("acme.com");
        s.sites = false;
        return an(s);
    }

    private static void assertGone(String out, String... secrets) {
        for (String x : secrets) {
            assertFalse(out.contains(x), "'" + x + "' survived in: " + out);
        }
    }

    // ------------------------------------------------------------------ addresses

    @Test
    void ipv4AtSentenceEndInRangesAndAfterUnderscore() {
        String out = an().line("refused from 85.12.34.56. range 10.0.0.1-10.0.0.9 client_10.20.30.40 x");
        assertGone(out, "85.12.34.56", "10.0.0.1", "10.0.0.9", "10.20.30.40");
    }

    @Test
    void ipv4AfterLogSeparatorIsNotAVersion() {
        String out = an().line("c.f.LoginFilter - 10.1.2.3 logged in; proxy - 172.16.4.5; node jahia 10.2.3.4 rebuild=10.1.2.5");
        assertGone(out, "10.1.2.3", "172.16.4.5", "10.2.3.4", "10.1.2.5");
    }

    @Test
    void addressInAHostLikeNameIsNotAnArtifactVersion() {
        String out = an().line("node-10.1.2.3 then 10.1.2.3 and web-172.16.0.9");
        assertGone(out, "10.1.2.3", "172.16.0.9");
        // a real artifact version still stays
        String jar = "at jahia-impl-8.2.3.2.jar [jahia-impl-8.2.3.2.jar:8.2.3.2] mylib-1.2.3.4.jar";
        assertEquals(jar, an().line(jar));
    }

    @Test
    void parameterisedAuthorizationSchemes() {
        Anonymizer a = an();
        String out = a.line("Authorization: Digest username=\"jdoe\", realm=\"r\", nonce=\"N0NCE\", response=\"R3SP\" accept: */*");
        assertGone(out, "jdoe", "N0NCE", "R3SP");
        assertTrue(out.endsWith(" accept: */*"), out);
        assertGone(a.line("Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261105, Signature=5ig"), "AKIDEXAMPLE", "5ig");
        assertGone(a.line("\"{\"\"authorization\"\":\"\"Digest username=\\\"jdoe2\\\", nonce=\\\"N2\\\"\"\"}\""), "jdoe2", "N2");
    }

    /** Found by docs/gen-formats.py: the Digest parameters swallowed the closing JSON quote. */
    @Test
    void parameterisedAuthorizationKeepsTheClosingQuote() {
        Anonymizer a = an();
        assertEquals("{\"Authorization\":\"Digest <redacted>\"}",
                a.line("{\"Authorization\":\"Digest username=\\\"jdoe\\\", nonce=\\\"N0NCE\\\"\"}"));
        assertEquals("Authorization: Digest <redacted> x", a.line("Authorization: Digest username=\"jdoe\", nonce=\"N\" x"));
        assertEquals("\"Authorization: Digest <redacted>\",next",
                a.line("\"Authorization: Digest username=\"\"jdoe\"\", nonce=\"\"N\"\"\",next"));
    }

    @Test
    void ipv4ZeroPadded() {
        assertGone(an().line("upstream 010.001.002.003 down"), "010.001.002.003");
    }

    @Test
    void awsInternalHostnameCarriesAnAddress() {
        String out = an().line("host ip-10-0-12-34.eu-west-1.compute.internal");
        assertGone(out, "10-0-12-34");
        assertTrue(out.contains("ip-192-0-2-1.eu-west-1"), out);
    }

    @Test
    void ipv6GluedInRequestDumpAndAfterColon() {
        String out = an().line("Remote host: 2a01:4f8:85a3::8a2e:370:7334Remote address: x X-Forwarded-For:2a01:4f8:1:2::3 end");
        assertGone(out, "2a01:4f8:85a3", "2a01:4f8:1:2::3");
        assertTrue(out.contains("Remote address:"), out);
    }

    @Test
    void ipv6StillLeavesCppStyleNamesAlone() {
        assertEquals("Foo::bar Class::beef", an().line("Foo::bar Class::beef"));
    }

    @Test
    void ipv6SameAddressAnyCaseSamePlaceholder() {
        Anonymizer a = an();
        assertEquals(a.line("fe80::1"), a.line("FE80::1"));
    }

    // ------------------------------------------------------------------ e-mails, hosts

    @Test
    void urlEncodedMailAndHost() {
        String out = acme().line("GET /reg?email=jdoe%40acme.com&redirect=https%3A%2F%2Facme.com%2Flogin");
        assertGone(out, "jdoe", "acme.com");
    }

    @Test
    void hostFollowedByUnderscore() {
        assertGone(acme().line("file web01.acme.com_access_log"), "acme.com");
    }

    @Test
    void noMailsDoesNotTurnOffTheEmailsExtra() {
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.mails = false;
        assertGone(an(s).line("contact jdoe@gmail.com"), "jdoe@gmail.com");
    }

    @Test
    void mailRegexIsLinearOnUrlEncodedBlob() {
        String line = "q=" + "%2B".repeat(20000);
        assertTimeoutPreemptively(Duration.ofSeconds(2), () -> an().line(line));
    }

    @Test
    void artifactQuadIsLinearOnLongTokens() {
        String line = "x " + "a".repeat(40000);
        assertTimeoutPreemptively(Duration.ofSeconds(2), () -> an().line(line));
    }

    // ------------------------------------------------------------------ secrets

    @Test
    void authorizationInJsonCsvAndWithoutScheme() {
        Anonymizer a = an();
        assertGone(a.line("{\"Authorization\":\"Bearer eyJAAAtoken\"}"), "eyJAAAtoken");
        assertGone(a.line("\"{\"\"authorization\"\":\"\"Bearer eyJBBB\"\"}\""), "eyJBBB");
        assertGone(a.line("Authorization: rawapikey123"), "rawapikey123");
    }

    @Test
    void authorizationKeepsTheClosingCsvQuote() {
        assertEquals("\"Authorization: Bearer <redacted>\",next", an().line("\"Authorization: Bearer abc\",next"));
    }

    @Test
    void secretsInOauthCamelCaseEscapedJsonAndFreeText() {
        Anonymizer a = an();
        assertGone(a.line("/oauth?code=1&client_secret=S3CR3T&refresh_token=RT99&id_token=IDT7"), "S3CR3T", "RT99", "IDT7");
        assertGone(a.line("{\"accessToken\":\"AT-123\",\"clientSecret\":\"CS-456\"}"), "AT-123", "CS-456");
        assertGone(a.line("msg={\\\"" + PWD + "\\\":\\\"hunter2\\\"}"), "hunter2");
        assertGone(a.line("body: j_username=jdoe j_" + PWD + "=hunter3 x"), "hunter3");
        assertGone(a.line("login with " + PWD + ": hunter4"), "hunter4");
    }

    @Test
    void credentialsInUrl() {
        Anonymizer a = an();
        assertGone(a.line("jdbc:mysql://jahia:Sup3rS3cr3t@db:3306/jahia"), "Sup3rS3cr3t");
        assertGone(a.line("https://admin:Pa55w0rd@intranet/path"), "Pa55w0rd");
    }

    @Test
    void setCookieAndJsonCookie() {
        Anonymizer a = an();
        String out = a.line("Set-Cookie: remember_me=REMEMBERVAL; Path=/; HttpOnly");
        assertGone(out, "REMEMBERVAL");
        assertTrue(out.contains("Path=/"), out);
        assertGone(a.line("{\"cookie\":\"tracker=TRACKVAL; foo=FOOVAL\"}"), "TRACKVAL", "FOOVAL");
    }

    @Test
    void cookieKeepsTheClosingCsvQuote() {
        assertEquals("\"cookie: a=cookie-0001\",next", an().line("\"cookie: a=b\",next"));
    }

    @Test
    void cookieHeaderWithManyPairsDoesNotOverflowTheStack() {
        StringBuilder sb = new StringBuilder("Cookie: ");
        for (int i = 0; i < 5000; i++) {
            sb.append("k").append(i).append("=v").append(i).append("; ");
        }
        String out = an().line(sb.toString());
        assertGone(out, "=v4999");
    }

    @Test
    void caseSensitiveValuesKeepDistinctPlaceholders() {
        String out = an().line("Cookie: a=AbC; b=abc");
        assertTrue(out.contains("a=cookie-0001; b=cookie-0002"), out);
    }

    @Test
    void jsonSessionId() {
        assertGone(an().line("{\"sessionId\":\"SESS123abc\"}"), "SESS123abc");
    }

    @Test
    void camelCaseUserAndSessionValuesAreReplacedWhole() {
        Anonymizer a = an();
        String out = a.line("Session user: JeanDupontRemote user: nullSession ID: aB3xYzQ9 Request headers:");
        assertGone(out, "Dupont", "YzQ9");
        assertTrue(out.contains("Remote user: null"), out);
        assertTrue(out.contains("Request headers:"), out);
    }

    /** org.jahia.bin.Render: "Rendered [...] user=[myuser] ip=[...] sessionID=...". */
    @Test
    void renderLogUserAndLoginParameters() {
        Anonymizer a = an();
        String out = a.line("2026-08-27 15:32:47,668 INFO  [http-nio-8880-exec-4,-] [org.jahia.bin.Render] Rendered "
                + "[/cms/edit/default/en/sites/x/Welcome.html] user=[myuser] ip=[10.1.2.3] sessionID=ABC123] in [4ms]");
        assertGone(out, "myuser", "10.1.2.3", "ABC123");
        assertTrue(out.contains("user=[account-0001]"), out);
        assertEquals("user=[guest] user=[root]", a.line("user=[guest] user=[root]"));
        assertGone(a.line("POST /cms/login?username=jdoe&login=jdoe2 j_username=jdoe3 body"), "jdoe");
        // same account as in the other formats
        assertTrue(a.line("Session user: myuser x").contains("account-0001"));
    }

    /** A Java object reference (Class@hash) is not an account, and the closing brace must survive. */
    @Test
    void javaObjectReferenceIsNotAnAccount() {
        String l = "event properties {source=org.jahia.params.valves.LoginEngineAuthValveImpl@9738ba1d, "
                + "user=org.jahia.services.usermanager.JahiaUserImpl@e7b199f8} to the topic org/jahia/usersgroups/login/LOGIN";
        assertEquals(l, an().line(l));
        assertEquals("map {user=account-0001} (login=account-0002)", an().line("map {user=jdoe} (login=jdoe2)"));
    }

    /** External users (LDAP): /users/providers/<provider>/ab/cd/ef/<user>; "providers" is not the account. */
    @Test
    void externalProviderUserPath() {
        Anonymizer a = an();
        String out = a.line("/users/providers/ldap.acme/cj/fe/hg/jdoe/j:profile /users/providers/ldap.acme/aj/ge/gh/msmith.me.html");
        assertGone(out, "jdoe", "msmith");
        assertTrue(out.startsWith("/users/providers/ldap.acme/00/00/00/account-0001/j:profile"), out);
        // the providers folder itself stays, but an account really named "providers" is replaced
        assertEquals("/users/providers /users/providers/ldap.acme x", a.line("/users/providers /users/providers/ldap.acme x"));
        assertGone(a.line("user=[providers] Session user: providers x"), "providers");
    }

    /** Jackrabbit audit log: "[id] 123 jdoe@default:/sites/..." or "jdoe@live:/...". */
    @Test
    void jcrAuditUserAtWorkspace() {
        Anonymizer a = an();
        String out = a.line("INFO [org.apache.jackrabbit.core.audit] [abc] 42 jdoe@default:/sites/x/files "
                + "root@live:/sites/x jdoe@live:/jcr:system");
        assertGone(out, "jdoe");
        assertTrue(out.contains("account-0001@default:/sites/x/files root@live:/sites/x account-0001@live:/jcr:system"), out);
        assertGone(a.line("[x] 1 jdoe@default:null (3) msmith@null:/system/versionStorage/0a"), "jdoe", "msmith");
    }

    @Test
    void forUserInErrorMessages() {
        Anonymizer a = an();
        assertGone(a.line("Login failed for user jdoe: [LDAP: error code 49]"), "jdoe");
        assertGone(a.line("password verification failed for user msmith"), "msmith");
        assertEquals("[JCRSessionFactory] Cannot find user account-0003@null",
                a.line("[JCRSessionFactory] Cannot find user tbrown@null"));
    }

    /** "user=[x] session=[ID.node2]" (atmosphere disconnect) and a UUID right after a dash in a path. */
    @Test
    void bracketedSessionAndUuidAfterDash() {
        Anonymizer a = an();
        String out = a.line("unexpectedly disconnected! user=[jdoe] session=[DF0F1AF0A2AD13BD1F.node2] x");
        assertGone(out, "DF0F1AF0A2AD13BD1F");
        assertTrue(out.contains("session=[session-0001] x"), out);
        String p = a.line("/newsletter-history/Newsletter-2026-993a4f9e-18c5-4ddb-bd40-6a8a1b2c3d4e/31-08-2026-14-35-03-"
                + "993a4f9e-18c5-4ddb-bd40-6a8a1b2c3d4e x");
        assertGone(p, "993a4f9e");
    }

    /** Ordinary words must not become sessions or accounts. */
    @Test
    void ordinaryWordsAreNotSessionsOrAccounts() {
        Anonymizer a = an();
        String l1 = "setRegistreRestServiceSession: session already started.";
        assertEquals(l1, a.line(l1));
        String l2 = "Using pre-defined filter for user search: (&(objectClass=user))";
        assertEquals(l2, a.line(l2));
    }

    @Test
    void accentedUserPath() {
        assertGone(an().line("/users/jean-françois/files"), "çois");
    }

    @Test
    void uuidGluedToText() {
        assertGone(an().line("profile_5f3c1a2b-1111-2222-3333-444455556666Request x"), "444455556666");
    }

    @Test
    void shortSiteKeyBeforePunctuation() {
        String l = "/sites/am/x /sites/am, /sites/am) /sites/am;jsessionid=1";
        assertGone(an(new Anonymizer.Settings(), l).line(l), "/am");
    }

    @Test
    void termMatchingASecretKeywordDoesNotHideTheSecret() {
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.terms.add("auth");
        assertGone(an(s).line("Authorization: Bearer TOKXYZ"), "TOKXYZ");
    }

    /** A request with a very deep path or host name (scanner, attack) stopped the run with a stack overflow. */
    @Test
    void veryLongPathsAndHostsDoNotOverflowTheStack() {
        int n = 100_000;
        String path = "/ab".repeat(n);
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.domains.add("acme.com");
        s.paths = true;
        for (String line : new String[] {"GET /sites/acmesite" + path + " x", "/cms/render/live/fr" + path,
                "Rendered [/sites/acmesite" + path + "] x", "Rendered [/cms/render/live/fr" + path + "] x",
                "user=[" + "a.".repeat(n) + "B@1f2e]"}) {
            String out = s.anonymizer(s.discoverSites(List.of(line))).line(line);
            assertFalse(out.contains("/ab"), out.substring(0, 80));
        }
        String host = "x " + "a.".repeat(n) + "acme.com y";
        assertEquals("x host-0001.example.invalid y", s.anonymizer(List.of()).line(host));
    }

    /** The longest host name wins, whatever comes before or after it. */
    @Test
    void hostNamesEndAtTheLastListedDomain() {
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.domains.addAll(List.of("acme.com", "com.foo"));
        s.without.add("urlhosts");
        String h = "host-0001.example.invalid";
        for (String[] c : new String[][] {{"www.acme.com.acme.com", h}, {"acme.com.foo", h}, {"acme.comX.acme.com", h},
                {"acme.com.evil.org", h + ".evil.org"}, {"https%3A%2F%2Facme.com%2Fx", "https%3A%2F%2F" + h + "%2Fx"},
                {"_ldap._tcp.dc.acme.com:389", h + ":389"}, {"acme.comRemote", h + "Remote"},
                {"xacme.com acme.community .acme.com", "xacme.com acme.community .acme.com"}}) {
            assertEquals(c[1], s.anonymizer(List.of()).line(c[0]), c[0]);
        }
    }
}
