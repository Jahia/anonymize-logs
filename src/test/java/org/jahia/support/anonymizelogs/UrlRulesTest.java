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
