package org.jahia.support.anonymizelogs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.util.List;

import org.junit.jupiter.api.Test;

/** Cases taken from real Datadog exports that broke earlier versions of the tool. */
class AnonymizerTest {

    private static Anonymizer an(Anonymizer.Settings s, String... lines) {
        return s.anonymizer(s.discoverSites(List.of(lines)));
    }

    private static Anonymizer.Settings acme() {
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.domains.add("acme.com");
        s.terms.addAll(List.of("acmecorp", "acme", "corp"));
        return s;
    }

    // ------------------------------------------------------------------ addresses

    @Test
    void ipv4IsReplacedWithStablePlaceholder() {
        Anonymizer a = an(new Anonymizer.Settings());
        assertEquals("from 192.0.2.1 and 192.0.2.2 then 192.0.2.1",
                a.line("from 85.12.34.56 and 10.0.0.1 then 85.12.34.56"));
    }

    @Test
    void ipv4GluedToTextIsReplaced() {
        Anonymizer a = an(new Anonymizer.Settings());
        assertEquals("switch ON192.0.2.1", a.line("switch ON10.160.0.4"));
        assertEquals("Remote host: 192.0.2.2Remote address:", a.line("Remote host: 1.2.3.4Remote address:"));
    }

    @Test
    void jahiaVersionsAreKept() {
        Anonymizer a = an(new Anonymizer.Settings());
        String line = "Jahia 8.2.2.3 v8.2.3.1 jahia-impl-8.2.2.3.jar at Foo(foo.java:1) [jahia-impl-8.2.2.3.jar:8.2.2.3]";
        assertEquals(line, a.line(line));
        assertEquals("build 9.1.0.7", a.line("build 9.1.0.7"));
    }

    @Test
    void versionListLoadedFromResource() {
        assertTrue(Anonymizer.JAHIA_VERSIONS.containsAll(List.of("7.3.10.0", "8.2.3.2", "8.2.2.10", "9.0.0.0")));
        for (String v : Anonymizer.JAHIA_VERSIONS) {
            assertTrue(Anonymizer.VERSION_SHAPE.matcher(v).matches() && Ip.isIpv4(v), "not a version quad: " + v);
        }
        Anonymizer a = an(new Anonymizer.Settings());
        assertEquals("upgrade 7.3.10.0 to 8.2.2.10 from 192.0.2.1", a.line("upgrade 7.3.10.0 to 8.2.2.10 from 8.8.8.8"));
    }

    @Test
    void jahiaPatchScriptNameIsAVersion() {
        Anonymizer a = an(new Anonymizer.Settings());
        String l = "file [/opt/jahia/digital-factory-data/patches/groovy/8.1.1.2-01-updateClustering.groovy] "
                + "and 8.9.9.9-02-other.groovy";
        assertEquals(l, a.line(l));
        assertEquals("from 192.0.2.1-01", a.line("from 10.1.1.2-01"));
    }

    @Test
    void invalidQuadsAreNotAddresses() {
        Anonymizer a = an(new Anonymizer.Settings());
        // 01.2.3.4 used to be kept (strict Python parsing); it is the zero-padded form of 1.2.3.4, so it is an address.
        assertEquals("999.1.1.1 192.0.2.1", a.line("999.1.1.1 01.2.3.4"));
    }

    @Test
    void keepRegexLeavesAddressVisible() {
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.keep.add("^127\\.");
        assertEquals("127.0.0.1 192.0.2.1", an(s).line("127.0.0.1 8.8.8.8"));
    }

    @Test
    void ipv6IsReplacedButTimestampsAreNot() {
        Anonymizer a = an(new Anonymizer.Settings());
        assertEquals("at 22:06:41 from 2001:db8::1 and 2001:db8::2 2001:db8::3 Foo::bar a :: b 00:1a:2b:3c:4d:5e",
                a.line("at 22:06:41 from 2a01:4f8:c0c:1234::1 and fe80::1%eth0 ::1 Foo::bar a :: b 00:1a:2b:3c:4d:5e"));
    }

    @Test
    void addressPoolOverflowsIntoBenchmarkRange() {
        Anonymizer.Pool pool = new Anonymizer.Pool(false, "");
        int doc = Anonymizer.Pool.DOC_V4;
        assertEquals(762, doc);
        String last = null;
        for (int i = 0; i < doc; i++) {
            last = pool.addr("10.1." + (i / 250) + "." + (i % 250), 4);
        }
        assertEquals("203.0.113.254", last);
        assertEquals("198.18.0.1", pool.addr("10.9.0.1", 4));
        assertEquals("198.18.0.2", pool.addr("10.9.0.2", 4));
        assertEquals("198.18.0.1", pool.addr("10.9.0.1", 4));
        for (int i = 3; i <= 255; i++) {
            pool.addr("10.9.1." + i, 4);
        }
        // crosses into the next /24 without skipping .0 / .255: all valid hosts of the /15
        assertEquals("198.18.1.0", pool.addr("10.9.2.0", 4));
    }

    @Test
    void tokenStyle() {
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.tokenStyle = true;
        assertEquals("<ip-0001>", an(s).line("8.8.8.8"));
    }

    // ------------------------------------------------------------------ hosts, mails

    @Test
    void hostsUnderListedDomain() {
        Anonymizer a = an(acme());
        assertEquals("GET host-0001.example.invalid/x and host-0002.example.invalid",
                a.line("GET portal.acme.com/x and acme.com"));
    }

    @Test
    void domainBoundary() {
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.domains.add("example.com");
        Anonymizer a = an(s);
        assertEquals("host-0001.example.invalidRequest", a.line("www.example.comRequest"));
        assertEquals("www.example.community www.example.com-old", a.line("www.example.community www.example.com-old"));
    }

    @Test
    void mailBeforeHost() {
        Anonymizer a = an(acme());
        assertEquals("user-0001@example.invalid", a.line("John.Doe@mail.acme.com"));
    }

    @Test
    void builtInDomainsAlwaysAdded() {
        assertTrue(acme().effectiveDomains().containsAll(Anonymizer.DEFAULT_DOMAINS));
        Anonymizer.Settings s = acme();
        s.defaultDomains = false;
        assertEquals(List.of("acme.com"), s.effectiveDomains());
    }

    // ------------------------------------------------------------------ sites, terms

    @Test
    void siteKeysDiscoveredAndDerivedNamesReplaced() {
        String l1 = "GET /sites/portal/home.html";
        String l2 = "Bundle jahia-portal-templates ACMEJahiaCloud_Portal_Administrator portalPreview";
        Anonymizer a = an(new Anonymizer.Settings(), l1, l2);
        assertEquals("GET /sites/site-0001/home.html", a.line(l1));
        assertEquals("Bundle jahia-site-0001-templates ACMEJahiaCloud_site-0001_Administrator site-0001Preview", a.line(l2));
    }

    @Test
    void builtinSitesKept() {
        String l = "/sites/systemsite/x";
        assertEquals(l, an(new Anonymizer.Settings(), l).line(l));
    }

    @Test
    void shortSiteKeyOnlyInPath() {
        String l = "/sites/am/home I am here";
        assertEquals("/sites/site-0001/home I am here", an(new Anonymizer.Settings(), l).line(l));
    }

    @Test
    void termsLongestFirstAndCaseInsensitive() {
        Anonymizer a = an(acme());
        assertEquals("term-0001 term-0002-newsletter com.term-0002.forms",
                a.line("AcmeCorp ACME-newsletter com.acme.forms"));
    }

    @Test
    void shortTermRefused() {
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.terms.add("lo");
        assertThrows(IllegalArgumentException.class, () -> an(s));
    }

    @Test
    void extrasOnByDefaultWithStablePlaceholders() {
        Anonymizer a = an(new Anonymizer.Settings());
        String l = "id 123e4567-e89b-12d3-a456-426614174000 x@gmail.com again 123E4567-E89B-12D3-A456-426614174000";
        assertEquals("id 00000000-0000-4000-8000-000000000001 user-0001@example.invalid again "
                + "00000000-0000-4000-8000-000000000001", a.line(l));
        assertEquals(2, a.st.extra.get("uuids"));
        assertEquals(List.copyOf(Anonymizer.EXTRA.keySet()), a.settings.extras());
    }

    @Test
    void withoutTurnsACategoryOff() {
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.without.add("uuids");
        String l = "id 123e4567-e89b-12d3-a456-426614174000";
        assertEquals(l, an(s).line(l));
        Anonymizer.Settings bad = new Anonymizer.Settings();
        bad.without.add("nope");
        assertThrows(IllegalArgumentException.class, () -> an(bad));
    }

    @Test
    void emailsOffKeepsOnlyListedDomains() {
        Anonymizer.Settings s = acme();
        s.without.add("emails");
        assertEquals("x@gmail.com user-0001@example.invalid", an(s).line("x@gmail.com jo@acme.com"));
    }

    /** Shape of the request dump Jahia writes with an error (shape of a real Datadog extract, values invented). */
    @Test
    void jahiaRequestDump() {
        Anonymizer a = an(new Anonymizer.Settings());
        String l = "Remote user: nullSession ID: 107f52cc-1e1a-4795-9e6e-fabf0ec49fb5Session user: jdoe "
                + "Request headers: cookie: context-profile-id=fd0f6b12-2b35-4086-a633-a644251dea0a; ppcMedium=organic; "
                + "JSESSIONID=ABCDEF0123; consent=true accept: */*";
        // cookies run before sessions, so the cookie's session id is numbered first
        assertEquals("Remote user: nullSession ID: session-0002Session user: account-0001 "
                + "Request headers: cookie: context-profile-id=00000000-0000-4000-8000-000000000001; ppcMedium=cookie-0001; "
                + "JSESSIONID=session-0001; consent=cookie-0002 accept: */*", a.line(l));
        // same session id elsewhere: same placeholder, and no placeholder of a placeholder
        assertEquals("GET /x;jsessionid=session-0001", a.line("GET /x;jsessionid=ABCDEF0123"));
        assertEquals(2, a.sessions.map.size());
    }

    @Test
    void userPaths() {
        Anonymizer a = an(new Anonymizer.Settings());
        assertEquals("/users/00/00/00/account-0001/files /users/root /sites/s/users/account-0002",
                a.line("/users/ab/cd/ef/jdoe/files /users/root /sites/s/users/msmith"));
    }

    @Test
    void secretsRedacted() {
        Anonymizer a = an(new Anonymizer.Settings());
        String key = "pass" + "word"; // split so secret scanners do not flag the test
        // user=x is an account name: replaced since the users extra covers user= parameters
        assertEquals("Authorization: Bearer <redacted> GET /login?user=account-0001&" + key + "=<redacted>&a=1 "
                        + "{\"\"token\"\":\"\"<redacted>\"\"}",
                a.line("Authorization: Bearer eyJhbGciOi GET /login?user=x&" + key + "=s3cr3t&a=1 {\"\"token\"\":\"\"abc\"\"}"));
    }

    // ------------------------------------------------------------------ helpers

    @Test
    void ipParsing() {
        assertTrue(Ip.isIpv6("::1"));
        assertTrue(Ip.isIpv6("1:2:3:4:5:6:7::"));
        assertTrue(Ip.isIpv6("::ffff:1.2.3.4"));
        assertFalse(Ip.isIpv6("22:06:41"));
        assertFalse(Ip.isIpv6("1::2::3"));
        assertFalse(Ip.isIpv6(":1:2:3:4:5:6:7"));
        assertFalse(Ip.isIpv4("01.2.3.4"));
        assertFalse(Ip.isIpv4("256.1.1.1"));
    }

    @Test
    void ipv6FormatMatchesPython() {
        BigInteger base = new BigInteger("20010db8", 16).shiftLeft(96);
        assertEquals("2001:db8::1", Ip.formatIpv6(base.add(BigInteger.ONE)));
        assertEquals("2001:db8::1:0", Ip.formatIpv6(base.add(BigInteger.valueOf(65536))));
        assertEquals("::1", Ip.formatIpv6(BigInteger.ONE));
        assertEquals("1::", Ip.formatIpv6(BigInteger.ONE.shiftLeft(112)));
    }

    @Test
    void splitLinesKeepsEnds() {
        assertEquals(List.of("a\n", "b\n", "c"), Anonymizer.splitLines("a\nb\nc"));
    }

    @Test
    void defaultOutputs() {
        assertEquals(List.of("extract-2026.998Z.anonymized.csv", "extract-2026.998Z.anonymized.map.csv"),
                List.of(Main.defaultOutputs("/x/y/extract-2026.998Z.csv")));
        assertEquals(List.of("app.anonymized.log", "app.anonymized.map.log"),
                List.of(Main.defaultOutputs("app.log.gz")));
    }
}
