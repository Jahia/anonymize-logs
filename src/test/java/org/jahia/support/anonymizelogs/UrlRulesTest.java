package org.jahia.support.anonymizelogs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

/** URL rules: personal parameters, hosts outside the public allowlist, optional page and file names. */
class UrlRulesTest {

    private static Anonymizer an(Anonymizer.Settings s, String... lines) {
        return s.anonymizer(s.discoverSites(List.of(lines)));
    }

    private static Anonymizer an() {
        return an(new Anonymizer.Settings());
    }

    @Test
    void personalParametersInUrls() {
        String out = an().line("GET /search?q=jean+dupont&lang=fr&firstname=Jean&page=2&city=&comment=Bonjour%20Paul HTTP/1.1");
        assertEquals("GET /search?q=value-0001&lang=fr&firstname=value-0002&page=2&city=&comment=value-0003 HTTP/1.1", out);
    }

    @Test
    void personalParametersInJson() {
        String out = an().line("form {\"lastname\":\"Dupont\",\"city\":\"Bruxelles\",\"newsletter\":\"yes\"} and {\\\"phone\\\":\\\"+32 2 555\\\"}");
        assertFalse(out.contains("Dupont") || out.contains("Bruxelles") || out.contains("555"), out);
        assertTrue(out.contains("\"newsletter\":\"yes\""), out);
    }

    /** Request dump: HTTP quality values are not a search, and an escaped "\n" ends the value. */
    @Test
    void acceptHeaderQualityIsNotAPersonalParameter() {
        String l = "accept-language: en-US,en;q=0.9\\n  accept: text/html,application/xml;q=0.8\\n  next: x";
        assertEquals(l, an().line(l));
        assertEquals("GET /s?q=value-0001\\n  host: x", an().line("GET /s?q=jahia\\n  host: x"));
    }

    @Test
    void browserVersionsInTheUserAgentStay() {
        String l = "user-agent: Mozilla/5.0 AppleWebKit/537.36 Chrome/99.0.100.51 Safari/537.36 Edg/99.0.150.36";
        assertEquals(l, an().line(l));
        // a real address after an ordinary path segment is still replaced
        assertEquals("GET /api/clients/192.0.2.1", an().line("GET /api/clients/10.1.2.3"));
        // a product name inside a path or a word is not a User-Agent token
        assertEquals("GET /api/Mobile/192.0.2.1 MyVersion/192.0.2.2 x-Chrome/192.0.2.3",
                an().line("GET /api/Mobile/10.1.2.3 MyVersion/10.4.5.6 x-Chrome/10.7.8.9"));
        String ua = "(KHTML, like Gecko) Version/27.2 Mobile/15E148 Safari/604.1|{Mozilla/5.0 Chrome/156.0.0.0 Safari/537.36";
        assertEquals(ua, an().line(ua));
    }

    /** --paths also covers request paths of error dumps and HTTP request lines (vanity URLs). */
    @Test
    void pathsOptionCoversRequestPaths() {
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.paths = true;
        Anonymizer a = an(s);
        String out = a.line("Authorization required for resource: /home/documentation/end-user/referrers.html\\n"
                + "URL: /home/documentation/end-user/referrers.html\\nMethod: GET");
        assertEquals("Authorization required for resource: /home/seg-0001/seg-0002/seg-0003.html\\n"
                + "URL: /home/seg-0001/seg-0002/seg-0003.html\\nMethod: GET", out);
        assertEquals("\"GET /de/seg-0004/seg-0005 HTTP/1.1\"", a.line("\"GET /de/kundenerfolge/der-kunde HTTP/1.1\""));
        String tech = "GET /modules/assets/css/style.css HTTP/1.1";
        assertEquals(tech, a.line(tech));
    }

    /** haproxy: IPv4-mapped IPv6 client, truncated X-Forwarded-For capture, ad click ids in the referer. */
    @Test
    void haproxyCaptures() {
        Anonymizer a = an();
        String out = a.line("::ffff:85.12.34.56:26185 [05/Nov/2026] {UA|::ffff:85.12.34.56,51.103.104.|h|||"
                + "https://x.example-shop.com/a?fbclid=PAZXh0bgNhZW0&gclid=Cj0KCQiA&ttclid=E_C_P&utm_medium=paid} 85.12.34.56");
        assertTrue(out.startsWith("::ffff:192.0.2.1:26185"), out);
        assertTrue(out.contains("|::ffff:192.0.2.1,ipprefix-0001.|"), out);
        assertTrue(out.endsWith("} 192.0.2.1"), out);
        assertFalse(out.contains("PAZXh0") || out.contains("Cj0KCQ") || out.contains("E_C_P") || out.contains("51.103.104"), out);
        assertTrue(out.contains("utm_medium=paid"), out);
    }

    @Test
    void versionAtSentenceEndIsNotAPartialAddress() {
        String l = "upgraded module to 3.6.0. done";
        assertEquals(l, an().line(l));
    }

    @Test
    void pathsOptionCoversFullUrls() {
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.paths = true;
        Anonymizer a = an(s);
        assertEquals("|https://host-0001.example.invalid/fr/seg-0001/seg-0002?utm_medium=paid}",
                a.line("|https://www.acme-shop.fr/fr/epargne-patrimoine/assurance-vie?utm_medium=paid}"));
        // public hosts (namespaces, docs) keep their path
        String ns = "xmlns=\"http://www.w3.org/2001/XMLSchema\" see https://maven.apache.org/guides/mini/index.html";
        assertEquals(ns, a.line(ns));
    }

    /** Request dump headers carry the public host name without a scheme. */
    @Test
    void hostHeadersAreReplaced() {
        String out = an().line("Request headers: host: www.customer-corp.fr x-host: app.customer-corp.io "
                + "x-forwarded-host: www.customer-corp.fr origin: https://www.customer-corp.fr "
                + "x-dynatrace-application: v=2;cookieDomain=customer-corp.fr;rid=1 Remote host: 10.1.2.3 Host: localhost:8080");
        assertFalse(out.contains("customer-corp"), out);
        assertTrue(out.contains("x-forwarded-host: host-0001.example.invalid"), out);
        assertTrue(out.contains("Host: localhost:8080"), out);
        String pub = "host: maven.apache.org";
        assertEquals(pub, an().line(pub));
    }

    @Test
    void allParamsReplacesEveryQueryValue() {
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.allParams = true;
        Anonymizer a = an(s);
        assertEquals("GET /x?lang=value-0001&utm_id=value-0002&page=value-0003 {image/png||}",
                a.line("GET /x?lang=fr&utm_id=1878931036782178&page=2 {image/png||}"));
        // values of the other rules keep their own placeholder
        assertEquals("/login?username=account-0001&password=<redacted>&q=value-0004",
                a.line("/login?username=jdoe&password=s3cret&q=x"));
        String plain = "GET /x?lang=fr&page=2";
        assertEquals(plain, an().line(plain));
    }

    /** A value encoded with '#' instead of '%' ("2026#7CBRAND"): with --all-params or [params] the fragment goes too. */
    @Test
    void allParamsTakesTheFragment() {
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.allParams = true;
        assertEquals("/a?c=value-0001&n=value-0002 {||}", an(s).line("/a?c=X#7CBRAND#7CBRAND_PRODUIT&n=G {||}"));
    }

    /** haproxy cuts X-Forwarded-For anywhere: "51.103.104" without its last dot, after an address. */
    @Test
    void truncatedAddressWithoutDot() {
        Anonymizer a = an();
        String out = a.line("{UA|2a01:4f8::1,51.103.104|h} {UA|85.12.34.56,51.103.104.|h} {UA|85.12.34.56,51.103|h}");
        assertEquals("{UA|2001:db8::1,ipprefix-0001|h} {UA|192.0.2.1,ipprefix-0001.|h} {UA|192.0.2.1,ipprefix-0002|h}", out);
        String v = "modules=[forms,1.2.3|news,2.0.1]";
        assertEquals(v, a.line(v));
    }

    @Test
    void paramsSectionWithWildcards() {
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.params.add("acme_*");
        s.params.add("utm_campaign");
        Anonymizer a = an(s);
        assertEquals("|https://host-0001.example.invalid/a?acme_medium=value-0001&acme_variant=value-0002"
                        + "&utm_campaign=value-0003&utm_medium=paid}",
                a.line("|https://www.example-shop.com/a?acme_medium=Ad&acme_variant=25-49ans"
                        + "&utm_campaign=2026%7CQ4&utm_medium=paid}"));
    }

    @Test
    void sameValueSamePlaceholder() {
        Anonymizer a = an();
        assertEquals("?q=value-0001", a.line("?q=Jahia"));
        assertEquals("&search=value-0001", a.line("&search=Jahia"));
    }

    @Test
    void hostsOutsideTheAllowlistAreReplaced() {
        Anonymizer a = an();
        String out = a.line("see https://intranet.customer-corp.net/x http://www.w3.org/2001/XMLSchema "
                + "https://maven.apache.org/pom https://client-prod.s3.amazonaws.com/f.zip http://www.jahia.org/jahia/nt/1.0");
        assertFalse(out.contains("customer-corp") || out.contains("client-prod"), out);
        assertTrue(out.contains("http://www.w3.org/2001/XMLSchema"), out);
        assertTrue(out.contains("https://maven.apache.org/pom"), out);
        assertTrue(out.contains("http://www.jahia.org/jahia/nt/1.0"), out);
        assertTrue(out.contains("https://host-0001.example.invalid/x"), out);
    }

    @Test
    void urlEncodedHostAndSharedHostingAreReplaced() {
        Anonymizer a = an();
        String out = a.line("redirect=https%3A%2F%2Fpartner.example-shop.com%2Fcart docs https://myorg.github.io/x");
        assertFalse(out.contains("example-shop") || out.contains("myorg"), out);
    }

    @Test
    void urlhostsCanBeTurnedOff() {
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.without.add("urlhosts");
        String l = "see https://intranet.customer-corp.net/x";
        assertEquals(l, an(s).line(l));
    }

    /** Render URL resolved by server name: no /sites/<key>/ in the path. */
    @Test
    void pathsOptionCoversRenderUrlsWithoutSites() {
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.paths = true;
        Anonymizer a = an(s);
        assertEquals("org.jahia.bin.Render: Rendered [/cms/render/live/fr/seg-0001/seg-0002] user=[guest] in [936ms]",
                a.line("org.jahia.bin.Render: Rendered [/cms/render/live/fr/glossaire/tag] user=[guest] in [936ms]"));
        assertEquals("GET /cms/edit/default/en_US/seg-0003/seg-0004.html", a.line("GET /cms/edit/default/en_US/news/my-article.html"));
        // no language segment
        assertEquals("Rendered [/cms/render/live/home/seg-0005/seg-0006/seg-0007/1/seg-0008.html] user=[guest]",
                a.line("Rendered [/cms/render/live/home/documentation/end-user/jexperience/1/referrers.html] user=[guest]"));
        String plain = "GET /cms/render/live/fr/glossaire/tag";
        assertEquals(plain, an(new Anonymizer.Settings()).line(plain));
    }

    /** JCR names with spaces inside "Rendered [...]": the brackets delimit the path. */
    @Test
    void pathsOptionHandlesNamesWithSpaces() {
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.paths = true;
        Anonymizer a = an(s);
        String out = a.line("Rendered [/cms/render/live/en/sites/acme/contents/blog/2024/Solr config for special characters.html] user=[guest]");
        assertEquals("Rendered [/cms/render/live/en/sites/acme/contents/seg-0001/2024/seg-0002.html] user=[guest]".replace("acme", "acme"),
                out.replace("site-0001", "acme"));
        String out2 = a.line("Rendered [/cms/render/live/en/sites/acme/home/docs/search-3.1 and 1.5/indexing/custom-indexing.csp.do]");
        assertFalse(out2.contains("and 1.5") || out2.contains("indexing/"), out2);
        assertTrue(out2.endsWith(".do]"), out2);
    }

    @Test
    void pageAndFileNamesStayByDefault() {
        String l = "GET /cms/render/live/en/sites/acmeportal/home/news/my-article.html";
        assertEquals("GET /cms/render/live/en/sites/site-0001/home/news/my-article.html", an(new Anonymizer.Settings(), l).line(l));
    }

    @Test
    void pathsOptionReplacesPageAndFileNamesKeepingStructure() {
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.paths = true;
        String l1 = "GET /cms/render/live/en/sites/acmeportal/home/news/my-article.html?x=1";
        String l2 = "/sites/acmeportal/files/CV_Jean_Dupont.pdf and /sites/acmeportal/home/news/j:translation_en";
        Anonymizer a = an(s, l1, l2);
        assertEquals("GET /cms/render/live/en/sites/site-0001/home/seg-0001/seg-0002.html?x=1", a.line(l1));
        assertEquals("/sites/site-0001/files/seg-0003.pdf and /sites/site-0001/home/seg-0001/j:translation_en", a.line(l2));
    }
}
