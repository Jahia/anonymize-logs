package org.jahia.support.anonymizelogs;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * The anonymisation engine: rules, placeholders and statistics.
 *
 * <p>Every distinct value gets a stable placeholder, so counts and correlations
 * still work on the output. Each line goes through the rules in a fixed order,
 * the most structured first: e-mails (they contain a hostname), hostnames (they
 * can contain digits), addresses, site keys, terms, then the optional extras.</p>
 *
 * <p>All patterns are compiled with {@link #FLAGS}: Unicode {@code \w}, {@code \d},
 * {@code \s}, and {@code $} only before {@code \n}, to behave like the Python
 * original on the same input.</p>
 */
public final class Anonymizer {

    static final int FLAGS = Pattern.UNICODE_CHARACTER_CLASS | Pattern.UNIX_LINES;
    static final int ICASE = FLAGS | Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE;
    /** For patterns that only ever match ASCII (addresses, UUIDs): Unicode classes cost a lot per position. */
    static final int ASCII = Pattern.UNIX_LINES;

    // ------------------------------------------------------------------ addresses

    /*
     * Guards only stop the match from starting or ending inside a longer dotted number
     * (8.2.2.3.1, 1.2.3.4.5). Everything else around an address is accepted, because
     * real log text puts anything there: a sentence end "from 10.1.2.3.", a range
     * "10.0.0.1-10.0.0.9", "client_10.1.2.3", glued Datadog lines "ON10.160.0.4" or
     * "1.2.3.4Remote address:". Versions are recognised afterwards (version list,
     * artifact name on the line, version words), not by the guards.
     */
    static final Pattern RE_IPV4 = Pattern.compile("(?<![\\d.])(\\d{1,3}(?:\\.\\d{1,3}){3})(?!\\d|\\.\\d)", ASCII);
    /*
     * Groups may be empty so compressed forms (2a01:4f8::1, fe80::1, ::1) are candidates;
     * Ip.isIpv6 then rejects what is not an address (22:06:41). Leading guard: no word
     * character before ("Foo::bar" stays), but a colon is accepted when it ends a label
     * ("X-Forwarded-For:2a01:..."). Trailing guard: only hex digits and ':' are refused,
     * so a glued label ("...7334Remote address:") ends the address.
     */
    static final Pattern RE_IPV6 = Pattern.compile("(?<![\\w])(?<![0-9A-Fa-f:]:)((?:[0-9A-Fa-f]{0,4}:){2,7}"
            + "(?:[0-9A-Fa-f]{1,4}|(?:\\d{1,3}\\.){3}\\d{1,3})?(?:%[0-9A-Za-z]+)?)(?![0-9A-Fa-f:]|\\.\\d)", ASCII);
    /** IPv4-mapped IPv6 (::ffff:10.1.2.3, haproxy on a dual-stack socket): the IPv4 rule replaces the quad. */
    static final Pattern RE_V4_MAPPED = Pattern.compile("(?i)^(?:0{0,4}:){2}ffff:(?:\\d{1,3}\\.){3}\\d{1,3}$", ASCII);
    /*
     * Truncated address at the end of a capture field (haproxy cuts X-Forwarded-For at the capture length):
     * ",51.103.104.|". Only between list or field separators, so "version 3.6.0. done" stays.
     */
    static final Pattern RE_IPV4_PREFIX = Pattern.compile("(?<=[|,{\"=]|, )(\\d{1,3}(?:\\.\\d{1,3}){1,2}\\.)(?=[|,}\"])"
            // without the last dot only right after another address of the list (",51.103.104|"): "forms,1.2.3|" stays
            + "|(?<=(?:\\d|[0-9A-Fa-f]:[0-9A-Fa-f]{0,4}|::[0-9A-Fa-f]{1,4}),)(\\d{1,3}(?:\\.\\d{1,3}){1,2})(?=[|}\"])", ASCII);
    static final Pattern HEX_DIGIT = Pattern.compile("[0-9A-Fa-f]");
    /** AWS internal host names carry the private address: ip-10-0-12-34.eu-west-1.compute.internal. */
    static final Pattern RE_AWS_HOST = Pattern.compile("(?<![\\w-])ip-(\\d{1,3})-(\\d{1,3})-(\\d{1,3})-(\\d{1,3})(?![\\d])",
            ASCII);

    /*
     * Version context only counts for a quad shaped like a Jahia version (7.x, 8.x, 9.x):
     * "Jahia 8.2.3.2" or "8.2.2.3-SNAPSHOT" stay, "c.f.LoginFilter - 10.1.2.3" or
     * "node jahia 10.2.3.4" do not. A bare "-" is no longer a version word: logback puts
     * " - " between the logger and the message.
     */
    static final Pattern VERSION_LEFT = Pattern.compile("(?:\\bversion|\\brelease|\\bv|\\bjahia|\\bbuild)\\s*[:=]?\\s*$", ICASE);
    /** "-SNAPSHOT", "_beta", or a Jahia patch script name: patches/groovy/8.1.1.2-01-update....groovy. */
    /**
     * User-Agent product tokens: Chrome/99.0.100.51 is a browser version, not an address. The token must start
     * a User-Agent word (after a space, a parenthesis, ';', ',', '|', '{' or a quote): "/api/Mobile/10.1.2.3" or
     * "MyVersion/10.1.2.3" are paths and names, their address is replaced.
     */
    static final Pattern UA_PRODUCT = Pattern.compile("(?:^|[\\s();,|{\"])(?:Chrome|Chromium|HeadlessChrome|CriOS|Safari|Firefox|FxiOS|Edg|Edge|EdgA|EdgiOS"
            + "|OPR|Opera|Version|AppleWebKit|Gecko|Mobile|SamsungBrowser|YaBrowser|Trident|MSIE|Electron)/$", ASCII);
    static final Pattern VERSION_RIGHT = Pattern.compile("[-_][A-Za-z]|-\\d{2}-", FLAGS);
    static final Pattern VERSION_SHAPE = Pattern.compile("(?:7|8|9)\\.\\d{1,2}\\.\\d{1,2}\\.\\d{1,2}", FLAGS);

    /**
     * Known Jahia versions, from {@code jahia-versions.txt} (released + announced). They are
     * valid dotted quads and would otherwise be rewritten as addresses. Exact matching on
     * purpose: a loose rule such as "starts with 8" would also swallow 8.8.8.8.
     */
    public static final Set<String> JAHIA_VERSIONS = loadVersions();

    private static Set<String> loadVersions() {
        try (java.io.InputStream in = Anonymizer.class.getResourceAsStream("/jahia-versions.txt")) {
            if (in == null) {
                throw new IllegalStateException("jahia-versions.txt missing from the jar");
            }
            Set<String> v = new HashSet<>();
            for (String l : new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8).split("\\R")) {
                String t = l.strip();
                if (!t.isEmpty() && !t.startsWith("#")) {
                    v.add(t);
                }
            }
            return java.util.Collections.unmodifiableSet(v);
        } catch (java.io.IOException e) {
            throw new IllegalStateException("cannot read jahia-versions.txt", e);
        }
    }

    static final Pattern ARCHIVE_AFTER = Pattern.compile("\\.(?:jar|war|zip|tgz)\\b", ASCII);
    /** A stack trace prints a version inside the artifact name, then bare: the first identifies the second. */
    // Leading guard: start only at the beginning of a token, or a long token is scanned from every position (quadratic).
    static final Pattern ARTIFACT_QUAD = Pattern.compile("(?:(?<![\\w.-])[A-Za-z_][\\w.-]*-|\\bv)(\\d{1,3}(?:\\.\\d{1,3}){3})"
            + "|(\\d{1,3}(?:\\.\\d{1,3}){3})(?=\\.(?:jar|war|zip|tgz)\\b)", FLAGS);

    // ------------------------------------------------------------------ hostnames

    /** Anonymised only under a suffix you name, never "any FQDN": that would destroy Java package names. */
    public static final List<String> DEFAULT_DOMAINS = List.of("cloud.jahia.com", "jahia.com", "datadoghq.eu", "datadoghq.com");

    /*
     * Trailing guard for names under a listed domain. Lines are concatenated
     * without a separator ("x@example.comRequest headers"), so an UPPERCASE letter
     * after the domain is a boundary. A lowercase letter, digit, '_' or '-' still
     * rejects the match: example.community is not example.com. Case-sensitive on
     * purpose while the rest of the pattern is not.
     */
    static final String DOMAIN_END = "(?-i:(?![a-z0-9-]))";
    /** Start of a host name: not inside a longer name, or right after a URL-encoded byte (https%3A%2F%2Facme.com). */
    static final String HOST_START = "(?:(?<![\\w.-])|(?<=%[0-9A-Fa-f]{2}))";
    /**
     * The labels a host name may start with, possibly none, so a bare apex (example.com) is caught as well as
     * www.example.com. Labels may start with '_' (SRV records: _ldap._tcp.dc.example.com).
     */
    static final Pattern HOST_LABELS = Pattern.compile(HOST_START + "(?=[\\w-])(?:[A-Za-z0-9_][\\w-]*+\\.)*+", ICASE);
    /** E-mail '@', also URL-encoded (j_username=jdoe%40acme.com). */
    static final String AT = "(?:@|%40)";

    // ------------------------------------------------------------------ site keys

    static final Pattern SITE_IN_PATH = Pattern.compile("/sites/([A-Za-z0-9][\\w-]*)", FLAGS);
    /** Site keys also appear as parameters: /callback.saml?siteKey=acme, site=acme. */
    static final Pattern SITE_IN_PARAM = Pattern.compile("(?i)[?&;\\s]site[_-]?key=([A-Za-z0-9][\\w-]*)", FLAGS);
    /** Jahia's own, not customer-identifying. */
    static final Set<String> BUILTIN_SITES = Set.of("systemsite", "templates", "all");

    // ------------------------------------------------------------------ extras

    /**
     * Extra categories, ALL ON by default: an anonymiser that needs to be told to remove a
     * session id is one that leaks it the day somebody forgets. Turn one off with
     * {@code --without NAME} or a {@code [without]} section. Values get stable placeholders
     * (session-0001, cookie-0001, account-0001, a placeholder UUID) so correlation survives.
     * Applied in this order, after the structured rules.
     */
    public static final Map<String, String> EXTRA;

    static {
        Map<String, String> x = new LinkedHashMap<>();
        x.put("authz", "Authorization header values -> <redacted>");
        x.put("passwords", "password, token, api key, secret in URLs and JSON -> <redacted>");
        x.put("cookies", "Cookie header values -> cookie-NNNN (session cookies -> session-NNNN)");
        x.put("sessions", "Session ID: / sessionid= values -> session-NNNN");
        x.put("jsessionid", ";jsessionid= / JSESSIONID= values -> session-NNNN");
        x.put("users", "user=[..], username=, login=, Session user:, Remote user:, user@default: (JCR audit), for user X, "
                + "/users/... paths -> account-NNNN");
        x.put("params", "personal URL and JSON values (q, search, firstname, lastname, phone, address, city, message...) and ad click ids "
                + "(fbclid, gclid...) -> value-NNNN");
        x.put("urlhosts", "hosts in http(s) URLs and in host headers (host:, x-forwarded-host:, cookieDomain=) outside the public "
                + "list (Jahia, its dependencies, standards) -> host-NNNN");
        x.put("emails", "every e-mail, not only the listed domains -> user-NNNN@example.invalid");
        x.put("uuids", "UUIDs (JCR identifiers, jExperience profile ids) -> stable placeholder UUID");
        EXTRA = java.util.Collections.unmodifiableMap(x);
    }

    /** A quote around a JSON key or value: ", "" (CSV-doubled) or \" (escaped JSON in a message). */
    static final String Q = "(?:\\\\?\"){0,2}";

    /*
     * Values stop at a quote or a backslash, so the closing quote of a CSV field survives
     * (a value that swallows it merges the next rows into one field).
     */
    static final Pattern X_AUTHZ = Pattern.compile("(?i)(authorization" + Q + "\\s*[:=]\\s*" + Q
            + "(?:[A-Za-z0-9-]+\\s+(?=[\\w-]+=))?(?:(?:bearer|basic|digest|negotiate|token|apikey)\\s+)?)"
            // parameterised schemes (Digest, AWS4-HMAC-SHA256, OAuth): every key=value / key="value" pair, else one token
            // a quoted value closes with the same quoting it opened with: \"v\" (escaped JSON), ""v"" (CSV), "v"
            + "((?:[\\w-]+=(?:\\\\\"[^\"\\\\]*\\\\\"|\"\"[^\"]*\"\"|\"[^\"\\\\]*\"|[^\\s\",;\\\\]+)(?:,\\s*)?){1,64}"
            + "|[^\\s\"\\\\,;]+)", ASCII);
    static final String SECRET_KEYS = "(?:j_)?(?:pass" + "word|passwd|pwd|secret|client[_-]?secret|token|access[_-]?token"
            + "|refresh[_-]?token|id[_-]?token|api[_-]?key)";
    /** JSON key, any quoting: "k":"v", ""k"":""v"", \"k\":\"v\", camelCase accessToken / clientSecret. */
    static final Pattern X_SECRET_JSON = Pattern.compile(
            "(?i)((?:\\\\?\"){1,2}" + SECRET_KEYS + "(?:\\\\?\"){1,2}\\s*:\\s*(?:\\\\?\"){1,2})([^\"\\\\]*)", ASCII);
    /** key=value or key: value, in a URL or in free text. */
    static final Pattern X_SECRET_KV = Pattern.compile(
            "(?i)((?<![\\w-])" + SECRET_KEYS + "\\s*[=:]\\s*)([^\\s&\"'\\\\,;]+)", ASCII);
    /** Credentials in a URL: jdbc:mysql://user:secret@db, https://admin:secret@intranet. */
    static final Pattern X_URL_CREDENTIALS = Pattern.compile("(?i)(\\b[a-z][a-z0-9+.-]*://[^\\s/:@\"]+:)([^\\s/@\"]+)(@)",
            ASCII);

    /** Start of a cookie header: Cookie:, Set-Cookie:, "cookie":"...". Pairs are then scanned one by one. */
    static final Pattern X_COOKIE_HEAD = Pattern.compile("(?i)(?<![A-Za-z0-9_])((?:set-)?cookie" + Q + "\\s*:\\s*" + Q + ")",
            ASCII);
    static final Pattern X_COOKIE_PAIR = Pattern.compile("([^=;\\s\"\\\\]+)=([^;\\s\"\\\\]*)", FLAGS);
    static final Pattern X_COOKIE_SEP = Pattern.compile(";\\s*", FLAGS);
    /** Set-Cookie attributes: their values are not customer data. */
    static final Set<String> COOKIE_ATTRIBUTES = Set.of("path", "domain", "expires", "max-age", "samesite", "priority");

    /*
     * Jahia's request dump glues fields together: "Remote user: nullSession ID: 107f...fb5Session user: jdoeRequest
     * headers:". A value therefore stops before the next known label, not before any capital letter (that cut
     * "JeanDupont" in two). A UUID is taken whole first.
     */
    static final String UUID_RE = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}";
    static final String FIELD_VALUE = "(" + UUID_RE + "|[^\\s,;\\]&\"'\\\\]+?)"
            + "(?=[\\s,;\\]&\"'\\\\]|(?-i:Session |Remote |Request |Method:|Protocol:|URL:)|$)";
    /** "Session ID: x", "sessionid=x", "sessionId":"x", and "session=[ID.node2]" (atmosphere disconnect messages). */
    // Bare "session" only with '=' (session=[ID]): "...ServiceSession: session already started" is prose.
    // "Session ID" may be glued to the previous field (nullSession ID:), the bare form may not (RestServiceSession: is prose).
    static final Pattern X_SESSION = Pattern.compile("(?i)((?:session[ _-]?id" + Q + "\\s*[=:]|(?<![A-Za-z])session" + Q
            + "\\s*=)\\s*" + Q + "\\[?)" + FIELD_VALUE, FLAGS);
    static final Pattern X_JSESSIONID = Pattern.compile("(?i)(jsessionid=)([^\\s;&\"'\\\\]+)", ASCII);
    /** user=[jdoe] (org.jahia.bin.Render), user=jdoe, username=, j_username=, login= in URLs and bodies. */
    static final Pattern X_USER_PARAM = Pattern.compile(
            "(?i)((?<![\\w-])(?:j_)?(?:user|username|login)=\\[?)([^\\]\\s&\"',;\\\\})]+)", FLAGS);
    /** org.jahia.services.usermanager.JahiaUserImpl@e7b199f8: a Java object reference, not an account name. */
    static final Pattern JAVA_OBJECT_REF = Pattern.compile("[A-Za-z_$][\\w$]*(?:\\.[A-Za-z_$][\\w$]*)++@[0-9a-f]{1,16}", ASCII);
    /** Jackrabbit audit log: "jdoe@default:/sites/...", "jdoe@default:null", "jdoe@null:/system/..." (user @ workspace :). */
    static final Pattern X_JCR_AUDIT_USER = Pattern.compile("(?<![\\p{L}\\p{N}._%+-])([\\p{L}\\p{N}._%+-]+)(@(?:default|live|null):)",
            FLAGS);
    /** Messages: "Login failed for user jdoe:", "verification failed for user jdoe", "Cannot find user jdoe@null". */
    static final Pattern X_FOR_USER = Pattern.compile("(?i)(\\b(?:for|find) user\\s+)([^\\s:,;'\"\\])}@]+)", FLAGS);
    static final Pattern X_USER_FIELD = Pattern.compile("(?i)((?:session|remote) user:\\s*)" + FIELD_VALUE, FLAGS);
    /** Jahia user nodes: /users/ab/cd/ef/jdoe (hashed) or /users/jdoe, also under /sites/x/users/. Any letter. */
    /* External users (LDAP...) live under /users/providers/<provider>/ab/cd/ef/<user>: the provider part is kept. */
    static final Pattern X_USER_PATH = Pattern.compile(
            "(/users/(?:providers/[^/\\s\"']+/)?)((?:[A-Za-z0-9]{2}/){3})?([\\p{L}\\p{N}._@%+-]+)", FLAGS);
    static final Set<String> BUILTIN_USERS = Set.of("guest", "root", "null", "system", "anonymous");
    /* '%' is in the lookbehind as well as in the local part, or each '%' of a URL-encoded blob starts a new scan. */
    static final Pattern X_ANY_MAIL = Pattern.compile("(?<![\\w.+%-])([\\w.+%-]+" + AT + "[\\w-]+(?:\\.[\\w-]+){1,32})", FLAGS);
    /* Only hex digits around are refused: a UUID often follows a dash in a path (Newsletter-2026-<uuid>/). */
    /* Personal values. Generic keys such as "name" or "text" are left out: Jahia uses them for node names. */
    static final String PERSONAL_KEYS = "(?:q|query|search|searchterm|keywords?|firstname|first_name|lastname|last_name|fullname"
            + "|full_name|surname|phone|telephone|tel|mobile|address|street|zip|zipcode|postcode|postal_code|city|birthdate"
            + "|date_of_birth|dob|message|comment"
            // ad and e-mail click ids: one per visitor and click, so they track a person across sites
            + "|fbclid|gclid|gbraid|wbraid|dclid|gclsrc|msclkid|ttclid|twclid|igshid|yclid|li_fat_id|epik|sccid|rdt_cid"
            + "|srsltid|mc_eid|_hsenc|_hsmi|mkt_tok|_kx|vero_id|oly_enc_id|oly_anon_id|wickedid)";
    // after ? or & only: ";q=0.9" in Accept headers is an HTTP quality value. A value stops at a backslash ("\n" escaped).
    static final Pattern X_PARAM_URL = Pattern.compile("(?i)([?&]" + PERSONAL_KEYS + "=)([^&\\s\"'#\\\\]+)", ASCII);
    static final Pattern X_PARAM_JSON = Pattern.compile(
            "(?i)((?:\\\\?\"){1,2}" + PERSONAL_KEYS + "(?:\\\\?\"){1,2}\\s*:\\s*(?:\\\\?\"){1,2})([^\"\\\\]+)", ASCII);
    /** A host in an http(s) URL, also URL-encoded (https%3A%2F%2Fhost). */
    static final Pattern X_URL_HOST = Pattern.compile("(?i)(https?(?:://|%3A%2F%2F))([A-Za-z0-9][A-Za-z0-9.-]*\\.[A-Za-z]{2,})", ASCII);
    /** Kept visible by urlhosts: plain entries match subdomains, "=host" entries match exactly. See public-hosts.txt. */
    static final Set<String> PUBLIC_HOST_SUFFIXES = new HashSet<>();
    static final Set<String> PUBLIC_HOSTS_EXACT = new HashSet<>();

    static {
        try (java.io.InputStream in = Anonymizer.class.getResourceAsStream("/public-hosts.txt")) {
            if (in == null) {
                throw new IllegalStateException("public-hosts.txt missing from the jar");
            }
            for (String l : new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8).split("\\R")) {
                String t = l.strip().toLowerCase(Locale.ROOT);
                if (t.isEmpty() || t.startsWith("#")) {
                    continue;
                }
                if (t.startsWith("=")) {
                    PUBLIC_HOSTS_EXACT.add(t.substring(1));
                } else {
                    PUBLIC_HOST_SUFFIXES.add(t);
                }
            }
        } catch (java.io.IOException e) {
            throw new IllegalStateException("cannot read public-hosts.txt", e);
        }
    }

    static boolean isPublicHost(String host) {
        String h = host.toLowerCase(Locale.ROOT);
        if (PUBLIC_HOSTS_EXACT.contains(h)) {
            return true;
        }
        for (int i = h.indexOf('.'), from = 0; from >= 0; from = i < 0 ? -1 : i + 1, i = h.indexOf('.', from)) {
            if (PUBLIC_HOST_SUFFIXES.contains(h.substring(from))) {
                return true;
            }
            if (i < 0) {
                break;
            }
        }
        return false;
    }

    /*
     * Repeated groups are possessive ("++"): Java runs them in a loop. A plain "+" recurses once per segment and
     * overflows the stack on a very deep path (about 2000 segments), which stopped the whole run.
     */
    /** Option --paths: the path under /sites/<key>/ in URLs and JCR paths, segment by segment. */
    static final Pattern X_SITE_PATH = Pattern.compile("(/sites/[^/\\s\"'?#\\[\\],;]+)((?:/[^/\\s\"'?#\\[\\],;]+)++)", FLAGS);
    /** Render URLs resolved by server name, without /sites/: /cms/render/live/fr/glossary/tag, /cms/render/live/home/x.html.
     *  Prefix and language (when present) kept. */
    static final Pattern X_RENDER_PATH = Pattern.compile(
            "(/cms/(?:render|edit|editframe|contribute|preview)/(?:live|default)"
            // a URL that goes on with /sites/ is the job of X_SITE_PATH
            + "(?!(?:/[a-z]{2}(?:_[A-Z]{2})?)?/sites/)(?:/[a-z]{2}(?:_[A-Z]{2})?(?=/))?)"
            + "((?:/(?!sites/)[^/\\s\"'?#\\[\\],;]+)++)", FLAGS);
    /** --paths: request paths of error dumps ("URL: /x", "resource: /x") and HTTP request lines ("GET /x HTTP/1.1"),
     *  vanity URLs included. Technical areas (/cms, /modules, /gwt, /repository, /engines) are left to the other rules. */
    static final Pattern X_REQUEST_PATH = Pattern.compile(
            // "URL:" without a word boundary: request dumps print "\nURL:" with a literal backslash-n
            "((?:URL:|\\bresource:|\\b(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH))\\s+)"
            + "(/(?!cms/|sites/|modules/|gwt/|repository/|engines/|jahia/|files/)[^\\s?#\"'\\\\\\[\\],;]+)", ASCII);
    /** Host headers of request dumps and tracing agents: the host has no scheme there, so X_URL_HOST misses it. */
    static final Pattern X_HEADER_HOST = Pattern.compile("(?i)(\\b(?:x-forwarded-host|x-forwarded-server|x-original-host|x-host|host"
            + "|cookieDomain)\\s*[:=]\\s*)([A-Za-z0-9][A-Za-z0-9.-]*\\.[A-Za-z]{2,})(?![\\w.-])", ASCII);
    /** --all-params: every key. */
    static final String ANY_QUERY_KEY = "[^=&?\\s\"'#|{}<>;/]+";

    /** --paths: path of a full URL (referer, redirect). Applied only when the host is not a public one. */
    static final Pattern X_URL_PATH = Pattern.compile(
            "(?i)(https?://([A-Za-z0-9][A-Za-z0-9.-]*)(?::\\d+)?)"
            + "(/(?!cms/|sites/|modules/|gwt/|repository/|engines/|jahia/|files/)[^\\s?#\"'\\\\\\[\\],;|{}<>]+)", ASCII);
    static final Pattern LANGUAGE_SEGMENT = Pattern.compile("[a-z]{2}(?:_[A-Z]{2})?", ASCII);

    /** Jahia structure, not content: kept so the shape of the path stays readable. */
    static final Set<String> STRUCTURAL_SEGMENTS = Set.of("home", "contents", "files", "groups", "users", "templates", "portlets",
            "modules", "mounts", "categories", "j:acl", "base");
    // an extension starts with a letter: ".html", ".do", ".pdf", never ".1" or ".5" (versions inside a name)
    static final Pattern FILE_EXTENSION = Pattern.compile("\\.[A-Za-z][A-Za-z0-9]{0,4}$", ASCII);
    /** org.jahia.bin.Render prints the path between brackets, so JCR names with spaces stay in one segment. */
    static final Pattern X_RENDERED_BRACKET = Pattern.compile("(Rendered \\[)([^\\]\\r\\n]+)(\\])", ASCII);
    static final Pattern X_SITE_PATH_SPACES = Pattern.compile("(/sites/[^/\\]]+)((?:/[^/\\]?#]+)++)", FLAGS);
    static final Pattern X_RENDER_PATH_SPACES = Pattern.compile(
            "(/cms/(?:render|edit|editframe|contribute|preview)/(?:live|default)"
            + "(?!(?:/[a-z]{2}(?:_[A-Z]{2})?)?/sites/)(?:/[a-z]{2}(?:_[A-Z]{2})?(?=/))?)((?:/(?!sites/)[^/\\]?#]+)++)", FLAGS);

    static final Pattern X_UUID = Pattern.compile("(?<![0-9a-fA-F])" + UUID_RE + "(?![0-9a-fA-F])", ASCII);
    static final String UUID_PLACEHOLDER = "00000000-0000-4000-8000-%012d";

    // ------------------------------------------------------------------ placeholders

    /** Stable placeholders for hostnames, e-mails, site keys and terms. Keys are case-insensitive. */
    static final class Named {
        private final String format;
        private final boolean caseSensitive;
        final Map<String, String> map = new LinkedHashMap<>();

        /** Host names, e-mails, site keys, terms, UUIDs: case does not make a different value. */
        Named(String format) {
            this(format, false);
        }

        /** Session ids, cookie values, account names: AbC and abc are different values. */
        Named(String format, boolean caseSensitive) {
            this.format = format;
            this.caseSensitive = caseSensitive;
        }

        /** Synchronized: worker threads share the pools, so one value gets one placeholder in the whole file. */
        synchronized String get(String original) {
            String key = caseSensitive ? original : original.toLowerCase(Locale.ROOT);
            return map.computeIfAbsent(key, k -> String.format(format, map.size() + 1));
        }
    }

    /** Placeholder addresses from the documentation ranges, so the output stays parseable. */
    static final class Pool {
        private static final String[] V4_NETS = {"192.0.2.0", "198.51.100.0", "203.0.113.0"}; // RFC 5737
        private static final BigInteger V6_BASE = new BigInteger("20010db8", 16).shiftLeft(96); // RFC 3849

        private final boolean token;
        private final String tokenFormat;
        final Map<String, String> map = new LinkedHashMap<>();
        private int v4Used;
        private long v6Next = 1;

        Pool(boolean token, String run) {
            this.token = token;
            this.tokenFormat = "<ip-" + run + "%04d>";
        }

        synchronized String addr(String raw, int version) {
            // IPv6 is case-insensitive: FE80::1 and fe80::1 are the same address.
            String original = version == 6 ? raw.toLowerCase(Locale.ROOT) : raw;
            String known = map.get(original);
            if (known != null) {
                return known;
            }
            String tok;
            if (token) {
                tok = String.format(tokenFormat, map.size() + 1);
            } else if (version == 4) {
                tok = nextV4();
            } else {
                tok = Ip.formatIpv6(V6_BASE.add(BigInteger.valueOf(v6Next++)));
            }
            map.put(original, tok);
            return tok;
        }

        /*
         * RFC 5737 has only 3 x 254 = 762 addresses, and there is no other IPv4
         * documentation range. Beyond that, 198.18.0.0/15 (RFC 2544 / 6815, benchmarking,
         * never routed): 131,070 more addresses that are still valid unicast IPv4 and
         * clearly not real. Private and CGNAT ranges are excluded on purpose: real
         * internal addresses of the cluster live there. Only then fall back to a token.
         */
        static final int DOC_V4 = V4_NETS.length * 254;
        static final long BENCH_BASE = Ip.parseIpv4("198.18.0.0");
        static final int BENCH_V4 = (1 << 17) - 2; // /15 without network and broadcast

        private String nextV4() {
            int i = v4Used;
            if (i < DOC_V4) {
                v4Used++;
                return Ip.formatIpv4(Ip.parseIpv4(V4_NETS[i / 254]) + 1 + i % 254); // .1 to .254 of each /24
            }
            if (i < DOC_V4 + BENCH_V4) {
                v4Used++;
                return Ip.formatIpv4(BENCH_BASE + 1 + (i - DOC_V4));
            }
            return String.format(tokenFormat, map.size() + 1);
        }
    }

    // ------------------------------------------------------------------ settings

    /** What to anonymise. Build it, then call {@link #anonymizer(Collection)}. */
    public static final class Settings {
        public List<String> domains = new ArrayList<>();
        public boolean defaultDomains = true;
        public boolean hosts = true;
        public boolean mails = true;
        public boolean sites = true;
        public List<String> extraSites = new ArrayList<>();
        public List<String> terms = new ArrayList<>();
        /** Extra categories turned off; all others are applied. */
        public Set<String> without = new LinkedHashSet<>();
        public List<String> keep = new ArrayList<>();
        public Set<String> versions = new HashSet<>(JAHIA_VERSIONS);
        public boolean tokenStyle;
        /** Carried by the named placeholders (host-k7f3-0001), see {@link RunId}; empty: host-0001. */
        String runId = "";
        /** Replace page and file names under /sites/<key>/ (off by default: they are what a diagnosis needs). */
        public boolean paths;
        /** Replace the value of every query parameter (off by default: parameters often explain the request). */
        public boolean allParams;
        /** More parameter names whose value is replaced; '*' matches any characters (acme_*). From [params]. */
        public List<String> params = new ArrayList<>();

        /**
         * Effective domain list: given ones first, then the built-ins not already listed. Common spellings
         * are normalised ("*.acme.com", ".acme.com", "@acme.com", "https://acme.com/") because the rule
         * matches the suffix literally and would otherwise match nothing, silently.
         */
        public List<String> effectiveDomains() {
            List<String> d = new ArrayList<>();
            for (String raw : domains) {
                String x = normaliseDomain(raw);
                if (!d.contains(x)) {
                    d.add(x);
                }
            }
            if (defaultDomains) {
                for (String x : DEFAULT_DOMAINS) {
                    if (!d.contains(x)) {
                        d.add(x);
                    }
                }
            }
            return d;
        }

        static String normaliseDomain(String raw) {
            String x = raw.strip().toLowerCase(Locale.ROOT);
            x = x.replaceFirst("^[a-z][a-z0-9+.-]*://", "");
            x = x.replaceFirst("[/?#].*$", "");
            x = x.replaceFirst(":\\d+$", "");
            x = x.replaceFirst("^[*@.]+", "").replaceFirst("^\\.+", "");
            if (x.isEmpty() || !x.matches("[a-z0-9_-]+(?:\\.[a-z0-9_-]+){1,32}")) {
                throw new IllegalArgumentException("invalid domain '" + raw + "': expected a suffix such as acme.com");
            }
            return x;
        }

        /** Site keys seen under /sites/ in the whole input, plus the extra ones. */
        public Set<String> discoverSites(Iterable<String> lines) {
            Set<String> keys = new LinkedHashSet<>();
            if (!sites) {
                return keys;
            }
            for (String line : lines) {
                discoverSitesIn(line, keys);
            }
            keys.addAll(extraSites);
            return keys;
        }

        /** Adds the site keys of one line (streamed discovery). Does nothing when site keys are off. */
        public void discoverSitesIn(String line, Set<String> keys) {
            if (!sites || line.indexOf("site") < 0 && line.indexOf("Site") < 0 && line.indexOf("SITE") < 0) {
                return;
            }
            for (Pattern p : List.of(SITE_IN_PATH, SITE_IN_PARAM)) {
                Matcher m = p.matcher(line);
                while (m.find()) {
                    if (!BUILTIN_SITES.contains(m.group(1).toLowerCase(Locale.ROOT))) {
                        keys.add(m.group(1));
                    }
                }
            }
        }

        /** Extra categories applied, in application order. */
        public List<String> extras() {
            return EXTRA.keySet().stream().filter(k -> !without.contains(k)).collect(Collectors.toList());
        }

        public Anonymizer anonymizer(Collection<String> siteKeys) {
            return new Anonymizer(this, siteKeys);
        }
    }

    // ------------------------------------------------------------------ state

    final Settings settings;
    final List<String> domains;
    private final Pattern hostRe;
    private final Pattern mailRe;
    private final Pattern siteRe;
    private final Pattern termRe;
    private final Pattern keepRe;
    /** --all-params or [params]: null when neither is set. */
    private final Pattern queryRe;
    /** Extra categories applied, computed once (not per line). */
    private final List<String> extras;
    /** Whether the site pattern has a "long" group (keys of 4+ characters). */
    private final boolean siteHasLong;
    private final List<String> domainLiterals;
    private final List<String> siteLiterals;
    private final List<String> termLiterals;
    private final List<String> siteLiteralsByLength;
    private final List<String> termLiteralsByLength;
    private final LiteralIndex siteIndex;
    private final LiteralIndex termIndex;

    // Placeholder pools: shared by the workers of a parallel run (see worker()).
    final Pool pool;
    final Named hosts;
    final Named mails;
    final Named sites;
    final Named terms;
    final Named sessions;
    final Named cookies;
    final Named accounts;
    final Named uuids;
    final Named values;
    final Named segments;
    final Named prefixes;
    /** Counters of THIS instance; a parallel run merges the workers' counters at the end. */
    final Stats st = new Stats();
    /** Terms that would also rewrite placeholders or the words the rules look for. */
    final List<String> termWarnings;
    static final List<String> PLACEHOLDER_WORDS = List.of("session", "cookie", "account", "host", "site", "term", "user",
            "example", "invalid", "redacted");

    /** Counters for the report. */
    static final class Stats {
        int v4;
        int v6;
        int hosts;
        int mails;
        int sites;
        int terms;
        int kept;
        int notAnIp;
        int knownVersion;
        int lineVersion;
        int versionLike;
        int paths;
        final Set<String> termForms = new TreeSet<>();
        final Set<String> lineSamples = new TreeSet<>();
        final Set<String> versionSamples = new TreeSet<>();
        final Set<String> unknownShape = new TreeSet<>();
        final Map<String, Integer> extra = new LinkedHashMap<>();

        void add(Stats o) {
            v4 += o.v4;
            v6 += o.v6;
            hosts += o.hosts;
            mails += o.mails;
            sites += o.sites;
            terms += o.terms;
            kept += o.kept;
            notAnIp += o.notAnIp;
            knownVersion += o.knownVersion;
            lineVersion += o.lineVersion;
            versionLike += o.versionLike;
            paths += o.paths;
            termForms.addAll(o.termForms);
            lineSamples.addAll(o.lineSamples);
            versionSamples.addAll(o.versionSamples);
            unknownShape.addAll(o.unknownShape);
            o.extra.forEach((k, v) -> extra.merge(k, v, Integer::sum));
        }
    }

    private static void check(Settings s) {
        for (String t : s.terms) {
            if (t.length() < 3) {
                throw new IllegalArgumentException("refusing term '" + t + "': shorter than 3 characters would "
                        + "shred ordinary text. Use a site key or --keep instead.");
            }
        }
        for (String a : s.without) {
            if (!EXTRA.containsKey(a)) {
                throw new IllegalArgumentException("unknown extra category '" + a + "', expected one of "
                        + String.join(", ", EXTRA.keySet()));
            }
        }
    }

    private Anonymizer(Settings s, Collection<String> siteKeys) {
        check(s);
        this.settings = s;
        this.domains = s.effectiveDomains();
        this.hostRe = s.hosts ? buildHostRe(domains) : null;
        // The "emails" extra (every address) is governed by --without emails only. --no-mails turns off
        // the listed-domain rule, which only matters when "emails" is off.
        this.mailRe = !s.without.contains("emails") ? X_ANY_MAIL : s.mails ? buildMailRe(domains) : null;
        this.extras = List.copyOf(s.extras());
        this.siteRe = buildSiteRe(siteKeys);
        this.siteHasLong = siteKeys.stream().anyMatch(k -> k.length() >= 4);
        this.domainLiterals = domains.stream().map(d -> d.toLowerCase(Locale.ROOT)).collect(Collectors.toList());
        this.siteLiterals = siteKeys.stream().map(k -> k.toLowerCase(Locale.ROOT)).distinct().collect(Collectors.toList());
        this.termLiterals = s.terms.stream().map(t -> t.toLowerCase(Locale.ROOT)).distinct().collect(Collectors.toList());
        this.siteLiteralsByLength = byLengthDesc(siteLiterals);
        this.termLiteralsByLength = byLengthDesc(termLiterals);
        this.siteIndex = LiteralIndex.of(siteLiteralsByLength);
        this.termIndex = LiteralIndex.of(termLiteralsByLength);
        this.termRe = buildTermRe(s.terms);
        this.queryRe = queryPattern(s);
        this.keepRe = s.keep.isEmpty() ? null
                : Pattern.compile(s.keep.stream().map(k -> "(?:" + k + ")").collect(Collectors.joining("|")), FLAGS);
        String run = s.runId.isEmpty() ? "" : s.runId + "-";
        this.pool = new Pool(s.tokenStyle, run);
        this.hosts = new Named("host-" + run + "%04d.example.invalid");
        this.mails = new Named("user-" + run + "%04d@example.invalid");
        this.sites = new Named("site-" + run + "%04d");
        this.terms = new Named("term-" + run + "%04d");
        this.sessions = new Named("session-" + run + "%04d", true);
        this.cookies = new Named("cookie-" + run + "%04d", true);
        this.accounts = new Named("account-" + run + "%04d", true);
        this.uuids = new Named(UUID_PLACEHOLDER);
        this.values = new Named("value-" + run + "%04d", true);
        this.segments = new Named("seg-" + run + "%04d", true);
        this.prefixes = new Named("ipprefix-" + run + "%04d");
        this.termWarnings = termWarnings(s.terms);
        for (String a : s.extras()) {
            st.extra.put(a, 0);
        }
    }

    private static List<String> termWarnings(List<String> terms) {
        List<String> warnings = new ArrayList<>();
        for (String t : terms) {
            String lt = t.toLowerCase(Locale.ROOT);
            PLACEHOLDER_WORDS.stream().filter(w -> w.contains(lt)).findFirst().ifPresent(w -> warnings.add("term '" + t
                    + "' also matches the placeholder word '" + w
                    + "': placeholders in the output are rewritten too, correlation may break"));
        }
        return warnings;
    }

    private static List<String> byLengthDesc(List<String> l) {
        List<String> sorted = new ArrayList<>(l);
        sorted.sort(Comparator.comparingInt(String::length).reversed());
        return sorted;
    }

    /** Longest first, so 'example.com' does not win over 'www.example.com' style overlaps. */
    private static String alternation(Collection<String> values) {
        List<String> sorted = new ArrayList<>(new LinkedHashSet<>(values));
        sorted.sort(Comparator.comparingInt(String::length).reversed());
        return sorted.stream().map(Pattern::quote).collect(Collectors.joining("|"));
    }

    static Pattern buildMailRe(List<String> domains) {
        if (domains.isEmpty()) {
            return null;
        }
        return Pattern.compile("(?<![\\w.+%-])([\\w.+%-]+" + AT + "(?:[A-Za-z0-9-]+\\.)*(?:" + alternation(domains) + "))"
                + DOMAIN_END, ICASE);
    }

    /** A listed domain, to be tried after each label of a {@link #HOST_LABELS} run. */
    static Pattern buildHostRe(List<String> domains) {
        if (domains.isEmpty()) {
            return null;
        }
        return Pattern.compile("(?:" + alternation(domains) + ")" + DOMAIN_END, ICASE);
    }

    static Pattern buildSiteRe(Collection<String> keys) {
        if (keys.isEmpty()) {
            return null;
        }
        List<String> shortKeys = keys.stream().filter(k -> k.length() < 4).collect(Collectors.toList());
        List<String> longKeys = keys.stream().filter(k -> k.length() >= 4).collect(Collectors.toList());
        List<String> parts = new ArrayList<>();
        if (!longKeys.isEmpty()) {
            // No trailing boundary: a key is also the prefix of derived names (portalPreview,
            // portal-templates). Leading guard rejects only an alphanumeric, so '-' and '_' are
            // allowed before: jahia-portal-templates, ACMEJahiaCloud_Portal_Administrator.
            parts.add("(?<![A-Za-z0-9])(?<long>" + alternation(longKeys) + ")");
        }
        if (!shortKeys.isEmpty()) {
            // Short keys only in a path context: a bare "am" in prose must survive.
            parts.add("(?<=/)(?<short>" + alternation(shortKeys) + ")(?=[/.?\"\\s,;:)\\]&#]|$)");
        }
        return Pattern.compile(String.join("|", parts), ICASE);
    }

    /** Case-insensitive, no word boundary: brand fragments live inside larger tokens. */
    static Pattern buildTermRe(List<String> terms) {
        if (terms.isEmpty()) {
            return null;
        }
        return Pattern.compile("(" + alternation(terms) + ")", ICASE);
    }

    // ------------------------------------------------------------------ rules

    /** A copy for a worker thread: same settings and patterns, SAME placeholder pools, its own counters. */
    private Anonymizer(Anonymizer p) {
        this.settings = p.settings;
        this.domains = p.domains;
        this.hostRe = p.hostRe;
        this.mailRe = p.mailRe;
        this.siteRe = p.siteRe;
        this.termRe = p.termRe;
        this.keepRe = p.keepRe;
        this.queryRe = p.queryRe;
        this.extras = p.extras;
        this.siteHasLong = p.siteHasLong;
        this.domainLiterals = p.domainLiterals;
        this.siteLiterals = p.siteLiterals;
        this.termLiterals = p.termLiterals;
        this.siteLiteralsByLength = p.siteLiteralsByLength;
        this.termLiteralsByLength = p.termLiteralsByLength;
        this.siteIndex = p.siteIndex;
        this.termIndex = p.termIndex;
        this.pool = p.pool;
        this.hosts = p.hosts;
        this.mails = p.mails;
        this.sites = p.sites;
        this.terms = p.terms;
        this.sessions = p.sessions;
        this.cookies = p.cookies;
        this.accounts = p.accounts;
        this.uuids = p.uuids;
        this.values = p.values;
        this.segments = p.segments;
        this.prefixes = p.prefixes;
        this.termWarnings = p.termWarnings;
        for (String a : extras) {
            st.extra.put(a, 0);
        }
    }

    /** New worker sharing this instance's pools. Merge its counters back with {@code st.add(worker.st)}. */
    Anonymizer worker() {
        return new Anonymizer(this);
    }

    /** Every placeholder pool, in map-file order. A new pool added here reaches the map file automatically. */
    Map<String, Map<String, String>> mappings() {
        Map<String, Map<String, String>> m = new LinkedHashMap<>();
        m.put("address", pool.map);
        m.put("host", hosts.map);
        m.put("email", mails.map);
        m.put("site", sites.map);
        m.put("term", terms.map);
        m.put("session", sessions.map);
        m.put("cookie", cookies.map);
        m.put("account", accounts.map);
        m.put("uuid", uuids.map);
        m.put("value", values.map);
        m.put("segment", segments.map);
        m.put("ipprefix", prefixes.map);
        return m;
    }

    /** Anonymise one line. Order matters, see the class comment. */
    /*
     * Prefilters. A regex is only run on a line that contains the literal it cannot match without.
     * They are read on the lower-cased ORIGINAL line: earlier rules only replace text with placeholders,
     * which never create a new match for a later rule, so "absent in the original" means "nothing to do".
     * Terms are the exception (they may match placeholder words), so they are checked on the current text.
     * On 4 KB request-dump lines this is most of the speed: Java runs each regex at every position.
     */
    private static boolean containsAny(String lower, List<String> literals) {
        for (String l : literals) {
            if (lower.contains(l)) {
                return true;
            }
        }
        return false;
    }

    /** Every SECRET_KEYS spelling contains one of these ("api" alone is in every /modules/api URL). */
    static final List<String> SECRET_LITERALS = List.of("passw", "pwd", "secret", "token", "apikey", "api_key", "api-key");

    public String line(String line) {
        String lower = line.toLowerCase(Locale.ROOT);
        if (mailRe != null && (lower.indexOf('@') >= 0 || lower.contains("%40"))) {
            line = scrubMails(line);
        }
        if (hostRe != null && containsAny(lower, domainLiterals)) {
            line = scrubHosts(line);
        }
        line = scrubAddresses(line, lower);
        if (siteRe != null && containsAny(lower, siteLiterals)) {
            line = scrubSites(line);
        }
        // Extras before terms: a term such as "auth" would otherwise turn "Authorization:" into
        // "term-0001orization:" and the token after it would no longer be recognised.
        for (String name : extras) {
            line = extra(name, line, lower);
        }
        // After the extras: values they replaced (account-, session-, <redacted>) keep their placeholder.
        if (queryRe != null && lower.indexOf('=') >= 0) {
            line = sub("params", queryRe, line, r -> r.group(1) + value(r.group(2)));
        }
        if (settings.paths && lower.contains("rendered [")) {
            line = scrubRenderedBrackets(line);
        }
        if (settings.paths && lower.contains("/sites/")) {
            line = scrubPaths(X_SITE_PATH, line);
        }
        if (settings.paths && lower.contains("/cms/")) {
            line = scrubPaths(X_RENDER_PATH, line);
        }
        if (settings.paths && (lower.contains("url:") || lower.contains("resource:") || lower.contains(" http/"))) {
            line = scrubLeadingPaths(X_REQUEST_PATH, 2, line);
        }
        if (settings.paths && lower.contains("://")) {
            line = scrubLeadingPaths(X_URL_PATH, 3, line);
        }
        if (termRe != null) {
            line = scrubTerms(line);
        }
        return line;
    }

    private String extra(String name, String line, String lower) {
        switch (name) {
            case "authz":
                return lower.contains("authorization") ? sub(name, X_AUTHZ, line, r -> r.group(1) + "<redacted>") : line;
            case "passwords":
                if (lower.contains("://") && lower.indexOf('@') >= 0) {
                    line = sub(name, X_URL_CREDENTIALS, line, r -> r.group(1) + "<redacted>" + r.group(3));
                }
                if (containsAny(lower, SECRET_LITERALS)) {
                    line = sub(name, X_SECRET_JSON, line, r -> r.group(1) + "<redacted>");
                    line = sub(name, X_SECRET_KV, line, r -> r.group(1) + "<redacted>");
                }
                return line;
            case "cookies":
                return lower.contains("cookie") ? cookies(line) : line;
            case "sessions":
                return lower.contains("session") ? sub(name, X_SESSION, line, r -> r.group(1) + session(r.group(2))) : line;
            case "jsessionid":
                return lower.contains("jsessionid") ? sub(name, X_JSESSIONID, line, r -> r.group(1) + session(r.group(2))) : line;
            case "users":
                if (lower.contains(" user:")) {
                    line = sub(name, X_USER_FIELD, line, r -> r.group(1) + account(r.group(2)));
                }
                if (lower.contains("for user ") || lower.contains("find user ")) {
                    line = sub(name, X_FOR_USER, line, r -> r.group(1) + account(r.group(2)));
                }
                if (lower.contains("@default:") || lower.contains("@live:") || lower.contains("@null:")) {
                    line = sub(name, X_JCR_AUDIT_USER, line, r -> account(r.group(1)) + r.group(2));
                }
                if (lower.contains("user=") || lower.contains("username=") || lower.contains("login=")) {
                    line = sub(name, X_USER_PARAM, line, r -> r.group(1) + account(r.group(2)));
                }
                if (lower.contains("/users/")) {
                    line = sub(name, X_USER_PATH, line, r -> {
                        // "/users/providers" (the folder of external providers) is not an account; only in a path
                        if (r.group(2) == null && "providers".equals(r.group(3)) && r.group(1).equals("/users/")) {
                            return r.group();
                        }
                        return r.group(1) + (r.group(2) == null ? "" : "00/00/00/") + account(r.group(3));
                    });
                }
                return line;
            case "emails":
                st.extra.put(name, st.mails); // done by scrubMails, before hostnames
                return line;
            case "uuids":
                return hasUuidShape(line) ? sub(name, X_UUID, line, r -> uuid(r.group())) : line;
            case "params":
                if (lower.indexOf('=') >= 0) {
                    line = sub(name, X_PARAM_URL, line, r -> r.group(1) + value(r.group(2)));
                }
                if (lower.indexOf('"') >= 0) {
                    line = sub(name, X_PARAM_JSON, line, r -> r.group(1) + value(r.group(2)));
                }
                return line;
            case "urlhosts":
                if (!lower.contains("://") && !lower.contains("%3a%2f%2f") && !lower.contains("host") && !lower.contains("cookiedomain")) {
                    return line;
                }
                return sub(name, X_HEADER_HOST, sub(name, X_URL_HOST, line, this::urlHost), this::urlHost);
            default:
                throw new IllegalStateException(name);
        }
    }

    private String urlHost(java.util.regex.MatchResult r) {
        String host = r.group(2);
        if (host.toLowerCase(Locale.ROOT).endsWith("example.invalid") || isPublicHost(host)) {
            return r.group();
        }
        return r.group(1) + hosts.get(host);
    }

    /** "acme_*" -> acme_[^=...]*, other characters literal. */
    static Pattern queryPattern(Settings s) {
        String keys;
        if (s.allParams) {
            keys = ANY_QUERY_KEY;
        } else if (s.params.isEmpty()) {
            return null;
        } else {
            keys = s.params.stream().map(k -> Arrays.stream(k.strip().split("\\*", -1)).map(Pattern::quote)
                    .collect(Collectors.joining("[^=&?\\s\"'#|{}<>;/]*"))).collect(Collectors.joining("|"));
        }
        // '#' included: a value encoded with '#' instead of '%' (2026#7CBRAND) would leave its end in the "fragment"
        return Pattern.compile("(?i)([?&](?:" + keys + ")=)([^&\\s\"'\\\\|{}<>]+)", ASCII);
    }

    /** replaceAll with a counter per category; the function returns literal text. */
    private String sub(String name, Pattern p, String line, java.util.function.Function<java.util.regex.MatchResult, String> f) {
        Matcher m = p.matcher(line);
        if (!m.find()) {
            return line;
        }
        m.reset();
        int[] n = {0};
        String out = m.replaceAll(r -> {
            n[0]++;
            return Matcher.quoteReplacement(f.apply(r));
        });
        st.extra.merge(name, n[0], Integer::sum);
        return out;
    }

    /** A value an earlier rule already replaced (JSESSIONID= is seen by cookies, sessions and jsessionid). */
    static final Pattern PLACEHOLDER = Pattern.compile("(?:session|cookie|account|term|site|value|seg)-(?:" + RunId.REGEX + "-)?\\d{4,}|.*@example\\.invalid");

    private String value(String v) {
        return PLACEHOLDER.matcher(v).matches() || "<redacted>".equals(v) ? v : values.get(v);
    }

    /** Option --paths: replaces each content segment under /sites/<key>/, keeping structure and file extension. */
    private String scrubPaths(Pattern pathRe, String line) {
        Matcher m = pathRe.matcher(line);
        StringBuilder out = new StringBuilder();
        int n = 0;
        while (m.find()) {
            StringBuilder p = new StringBuilder(m.group(1));
            for (String seg : m.group(2).substring(1).split("/", -1)) {
                p.append('/').append(segment(seg));
            }
            n++;
            m.appendReplacement(out, Matcher.quoteReplacement(p.toString()));
        }
        m.appendTail(out);
        st.paths += n;
        return out.toString();
    }

    private String scrubRenderedBrackets(String line) {
        Matcher m = X_RENDERED_BRACKET.matcher(line);
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            String path = scrubPaths(X_SITE_PATH_SPACES, m.group(2));
            path = scrubPaths(X_RENDER_PATH_SPACES, path);
            m.appendReplacement(out, Matcher.quoteReplacement(m.group(1) + path + m.group(3)));
        }
        m.appendTail(out);
        return out.toString();
    }

    /** Request paths and full-URL paths: everything before group {@code pathGroup} is kept as is. */
    private String scrubLeadingPaths(Pattern re, int pathGroup, String line) {
        Matcher m = re.matcher(line);
        StringBuilder out = new StringBuilder();
        int n = 0;
        while (m.find()) {
            if (pathGroup == 3 && isPublicHost(m.group(2))) {
                m.appendReplacement(out, Matcher.quoteReplacement(m.group()));
                continue;
            }
            String[] segs = m.group(pathGroup).substring(1).split("/", -1);
            StringBuilder p = new StringBuilder();
            for (int i = 0; i < segs.length; i++) {
                // a leading language (/de/, /en_US/) is structure, not content
                p.append('/').append(i == 0 && LANGUAGE_SEGMENT.matcher(segs[i]).matches() ? segs[i] : segment(segs[i]));
            }
            n++;
            m.appendReplacement(out, Matcher.quoteReplacement(line.substring(m.start(), m.start(pathGroup)) + p));
        }
        m.appendTail(out);
        st.paths += n;
        return out.toString();
    }

    private String segment(String seg) {
        String lower = seg.toLowerCase(Locale.ROOT);
        // numbers (versions, page numbers) identify nothing and help reading the path
        if (seg.isEmpty() || STRUCTURAL_SEGMENTS.contains(lower) || seg.startsWith("j:") || seg.startsWith("jcr:")
                || seg.chars().allMatch(Character::isDigit)
                || PLACEHOLDER.matcher(seg).matches() || seg.startsWith("00000000-0000-4000-8000-")) {
            return seg;
        }
        Matcher ext = FILE_EXTENSION.matcher(seg);
        if (ext.find() && ext.start() > 0) {
            String base = seg.substring(0, ext.start());
            // already replaced by an earlier path rule (seg-0002.html): keep it
            if (PLACEHOLDER.matcher(base).matches()) {
                return seg;
            }
            return segments.get(base) + seg.substring(ext.start());
        }
        return segments.get(seg);
    }

    private String session(String v) {
        return "null".equalsIgnoreCase(v) || PLACEHOLDER.matcher(v).matches() ? v : sessions.get(v);
    }

    /** Words that follow "for user" in Jahia messages without being an account: "filter for user search:". */
    static final Set<String> NOT_ACCOUNTS = Set.of("search", "filter", "query", "lookup", "authentication", "login",
            "creation", "deletion", "properties");

    private String account(String v) {
        if (BUILTIN_USERS.contains(v.toLowerCase(Locale.ROOT)) || NOT_ACCOUNTS.contains(v.toLowerCase(Locale.ROOT))
                || PLACEHOLDER.matcher(v).matches()
                || JAVA_OBJECT_REF.matcher(v).matches()) {
            return v;
        }
        return accounts.get(v);
    }

    /** A '-' preceded by 8 hex digits and followed by 4 hex digits and a '-': cheap test before the regex. */
    static boolean hasUuidShape(String s) {
        int i = s.indexOf('-', 8);
        while (i >= 0 && i + 5 < s.length()) {
            if (isHexRun(s, i - 8, i) && isHexRun(s, i + 1, i + 5) && s.charAt(i + 5) == '-') {
                return true;
            }
            i = s.indexOf('-', i + 1);
        }
        return false;
    }

    private static boolean isHexRun(String s, int from, int to) {
        for (int k = from; k < to; k++) {
            if (Character.digit(s.charAt(k), 16) < 0 || s.charAt(k) > 'f') {
                return false;
            }
        }
        return true;
    }

    private String uuid(String v) {
        // Already a placeholder (second run on an anonymised file): leave it.
        return v.startsWith("00000000-0000-4000-8000-") ? v : uuids.get(v);
    }

    /**
     * Keeps cookie names, replaces values. A UUID or a session cookie joins its own pool for correlation.
     * The pairs are scanned one by one: a single regex with a repeated group recurses once per pair and
     * overflows the stack on a long Cookie header.
     */
    private String cookies(String line) {
        Matcher head = X_COOKIE_HEAD.matcher(line);
        if (!head.find()) {
            return line;
        }
        StringBuilder out = new StringBuilder(line.length());
        Matcher pair = X_COOKIE_PAIR.matcher(line);
        Matcher sep = X_COOKIE_SEP.matcher(line);
        int copied = 0;
        int n = 0;
        do {
            int pos = head.end();
            out.append(line, copied, pos);
            while (pos < line.length()) {
                pair.region(pos, line.length());
                if (!pair.lookingAt()) {
                    break;
                }
                String name = pair.group(1);
                String value = pair.group(2);
                out.append(name).append('=').append(cookieValue(name, value));
                n++;
                pos = pair.end();
                sep.region(pos, line.length());
                if (!sep.lookingAt()) {
                    break;
                }
                out.append(line, pos, sep.end());
                pos = sep.end();
            }
            copied = pos;
        } while (head.find(copied));
        out.append(line, copied, line.length());
        st.extra.merge("cookies", n, Integer::sum);
        return out.toString();
    }

    private String cookieValue(String name, String value) {
        String lower = name.toLowerCase(Locale.ROOT);
        if (value.isEmpty() || PLACEHOLDER.matcher(value).matches() || COOKIE_ATTRIBUTES.contains(lower)) {
            return value;
        }
        if (lower.contains("session")) {
            return sessions.get(value);
        }
        if (X_UUID.matcher(value).matches()) {
            return uuid(value);
        }
        return cookies.get(value);
    }

    private String scrubMails(String text) {
        if (mailRe == null) {
            return text;
        }
        return mailRe.matcher(text).replaceAll(m -> {
            st.mails++;
            // jdoe%40acme.com and jdoe@acme.com are the same address.
            return Matcher.quoteReplacement(mails.get(m.group(1).replace("%40", "@")));
        });
    }

    private String scrubHosts(String text) {
        if (hostRe == null) {
            return text;
        }
        Matcher labels = HOST_LABELS.matcher(text);
        Matcher domain = hostRe.matcher(text);
        StringBuilder out = new StringBuilder(text.length());
        int copied = 0;
        int from = 0;
        while (from < text.length() && labels.find(from)) {
            int end = hostEnd(text, domain, labels.start(), labels.end());
            if (end < 0) {
                from = labels.start() + 1;
            } else {
                st.hosts++;
                out.append(text, copied, labels.start()).append(hosts.get(text.substring(labels.start(), end)));
                copied = end;
                from = end;
            }
        }
        return out.append(text, copied, text.length()).toString();
    }

    /**
     * End of the longest host name starting at {@code start}, or -1: the last label of the run after which a listed
     * domain follows. A loop, not a regex "(label.)*domain": that one overflows the stack on thousands of labels.
     */
    private static int hostEnd(String text, Matcher domain, int start, int labelsEnd) {
        int pos = labelsEnd;
        while (true) {
            if (domain.region(pos, text.length()).lookingAt()) {
                return domain.end();
            }
            if (pos <= start) {
                return -1;
            }
            pos = Math.max(start, text.lastIndexOf('.', pos - 2) + 1);
        }
    }

    /** Digit, dot, digit: no IPv4 and no artifact version without it. */
    static boolean hasDottedDigits(String s) {
        for (int i = s.indexOf('.', 1); i >= 0 && i + 1 < s.length(); i = s.indexOf('.', i + 1)) {
            if (Character.isDigit(s.charAt(i - 1)) && Character.isDigit(s.charAt(i + 1))) {
                return true;
            }
        }
        return false;
    }

    /** An uncompressed IPv6 has at least three "hex:" groups in a row (a time 22:06:41 has two). */
    static boolean hasHexColonRun(String s) {
        int run = 0;
        int hex = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == ':' && hex > 0 && hex <= 4) {
                if (++run >= 3) {
                    return true;
                }
                hex = 0;
            } else if (c < 128 && Character.digit(c, 16) >= 0) {
                hex++;
            } else {
                run = 0;
                hex = 0;
            }
        }
        return false;
    }

    /*
     * A quad after "name-" only counts as an artifact version when it is shaped like a Jahia version or listed:
     * "node-10.1.2.3" or "web-172.16.0.9" are host-like names carrying a real address, and a version found here
     * keeps the same quad everywhere on the line. A quad followed by .jar/.war/.zip/.tgz always counts.
     */
    Set<String> lineVersions(String text) {
        Set<String> found = new HashSet<>();
        Matcher m = ARTIFACT_QUAD.matcher(text);
        while (m.find()) {
            if (m.group(2) != null) {
                found.add(m.group(2));
            } else if (VERSION_SHAPE.matcher(m.group(1)).matches() || settings.versions.contains(m.group(1))
                    || ARCHIVE_AFTER.matcher(text).region(m.end(1), text.length()).lookingAt()) {
                found.add(m.group(1));
            }
        }
        return found;
    }

    /** Version context ("Jahia 8.2.3.2", "8.2.2.3-SNAPSHOT"), only for a quad shaped like a Jahia version. */
    static boolean looksLikeVersion(String text, String quad, int start, int end) {
        if (!VERSION_SHAPE.matcher(quad).matches()) {
            return false;
        }
        return VERSION_LEFT.matcher(text.substring(Math.max(0, start - 24), start)).find()
                || VERSION_RIGHT.matcher(text.substring(end, Math.min(text.length(), end + 4))).lookingAt();
    }

    private String scrubAddresses(String original, String lower) {
        boolean dottedDigits = hasDottedDigits(original);
        boolean colonPair = original.indexOf("::") >= 0 || hasHexColonRun(original);
        boolean awsHost = lower.contains("ip-");
        if (!dottedDigits && !colonPair && !awsHost) {
            return original;
        }
        Set<String> local = dottedDigits ? lineVersions(original) : Set.of();
        String aws = !awsHost ? original : RE_AWS_HOST.matcher(original).replaceAll(m -> {
            String quad = m.group(1) + "." + m.group(2) + "." + m.group(3) + "." + m.group(4);
            if (!Ip.isIpv4(quad) || (keepRe != null && keepRe.matcher(quad).find())) {
                return Matcher.quoteReplacement(m.group());
            }
            st.v4++;
            return Matcher.quoteReplacement("ip-" + pool.addr(quad, 4).replace('.', '-'));
        });
        String text = !colonPair ? aws : RE_IPV6.matcher(aws).replaceAll(m -> {
            String raw = m.group(1);
            int pct = raw.indexOf('%');
            String bare = pct >= 0 ? raw.substring(0, pct) : raw;
            // A bare '::' separator is not an address.
            if (!HEX_DIGIT.matcher(bare).find() || !Ip.isIpv6(bare)) {
                return Matcher.quoteReplacement(raw);
            }
            if (RE_V4_MAPPED.matcher(bare).matches()) {
                return Matcher.quoteReplacement(raw); // same placeholder as the plain IPv4, by the IPv4 pass
            }
            if (keepRe != null && keepRe.matcher(raw).find()) {
                st.kept++;
                return Matcher.quoteReplacement(raw);
            }
            st.v6++;
            return Matcher.quoteReplacement(pool.addr(raw, 6));
        });
        // The version context is read on the string being scanned, i.e. after the IPv6 pass.
        final String scanned = text;
        if (!dottedDigits) {
            return scanned;
        }
        String v4 = RE_IPV4.matcher(scanned).replaceAll(m -> {
            String raw = m.group(1);
            if (!Ip.isIpv4(raw)) {
                // Zero-padded appliance format (010.001.002.003) is still an address; anything else is not.
                if (!Ip.isIpv4(Ip.stripLeadingZeros(raw))) {
                    st.notAnIp++;
                    return raw;
                }
            }
            if (keepRe != null && keepRe.matcher(raw).find()) {
                st.kept++;
                return raw;
            }
            if (settings.versions.contains(raw)) {
                st.knownVersion++;
                return raw;
            }
            if (local.contains(raw)) {
                st.lineVersion++;
                st.lineSamples.add(raw);
                return raw;
            }
            int from = m.start(1) - 24;
            if (from > 0 && UA_PRODUCT.matcher(scanned.substring(from, m.start(1))).find()
                    || from <= 0 && UA_PRODUCT.matcher(scanned.substring(0, m.start(1))).find()) {
                st.versionLike++;
                st.versionSamples.add(raw);
                return raw;
            }
            if (looksLikeVersion(scanned, raw, m.start(1), m.end(1))) {
                st.versionLike++;
                st.versionSamples.add(raw);
                return raw;
            }
            if (VERSION_SHAPE.matcher(raw).matches()) {
                st.unknownShape.add(raw);
            }
            st.v4++;
            return pool.addr(raw, 4);
        });
        return RE_IPV4_PREFIX.matcher(v4).replaceAll(m -> {
            String raw = m.group(1) != null ? m.group(1) : m.group(2);
            boolean dot = raw.endsWith(".");
            String bare = dot ? raw.substring(0, raw.length() - 1) : raw;
            String padded = bare + ".0".repeat(4 - bare.split("\\.").length);
            if (!Ip.isIpv4(padded) || (keepRe != null && keepRe.matcher(raw).find())) {
                return Matcher.quoteReplacement(raw);
            }
            st.v4++;
            return Matcher.quoteReplacement(prefixes.get(bare) + (dot ? "." : ""));
        });
    }

    /** Decides whether a literal found at [start, end) of the line counts as a match. */
    interface Guard {
        boolean ok(String line, int start, int end, String literal);
    }

    /** Receives each accepted match (original text, not lower-cased) and returns its replacement. */
    interface Replacer {
        String replace(String found, String literal);
    }

    /**
     * Case-insensitive literal replacement, leftmost first and, at one position, the longest literal whose
     * guard passes: the same result as a "(lit1|lit2|...)" regex with literals sorted longest first, but each
     * literal is located with indexOf instead of being tried at every position (the regex was half of the run
     * time on 4 KB lines). {@code literals} must be lower-case and sorted longest first.
     */
    static String replaceLiterals(String line, List<String> literals, Guard guard, Replacer replacer) {
        return replaceLiterals(line, LiteralIndex.of(literals), guard, replacer);
    }

    /** Literals grouped by first character, longest first in each group: one pass over the line finds them all. */
    static final class LiteralIndex {
        final String[][] byFirst = new String[128][];
        final List<String> nonAscii = new ArrayList<>();

        static LiteralIndex of(List<String> lowerLongestFirst) {
            LiteralIndex ix = new LiteralIndex();
            Map<Character, List<String>> m = new LinkedHashMap<>();
            for (String l : lowerLongestFirst) {
                if (l.isEmpty()) {
                    continue;
                }
                char c = l.charAt(0);
                if (c < 128) {
                    m.computeIfAbsent(c, k -> new ArrayList<>()).add(l);
                } else {
                    ix.nonAscii.add(l);
                }
            }
            m.forEach((c, l) -> ix.byFirst[c] = l.toArray(new String[0]));
            return ix;
        }
    }

    static String replaceLiterals(String line, LiteralIndex ix, Guard guard, Replacer replacer) {
        String lower = line.toLowerCase(Locale.ROOT);
        if (lower.length() != line.length()) {
            return null; // a character changed length when lower-cased: offsets differ, caller falls back to the regex
        }
        StringBuilder out = null;
        int copied = 0;
        int len = lower.length();
        int i = 0;
        while (i < len) {
            char c = lower.charAt(i);
            String[] cands = c < 128 ? ix.byFirst[c] : null;
            String hit = null;
            if (cands != null) {
                for (String lit : cands) {
                    if (lower.startsWith(lit, i) && (guard == null || guard.ok(line, i, i + lit.length(), lit))) {
                        hit = lit;
                        break;
                    }
                }
            }
            if (hit == null && c >= 128) {
                for (String lit : ix.nonAscii) {
                    if (lower.startsWith(lit, i) && (guard == null || guard.ok(line, i, i + lit.length(), lit))) {
                        hit = lit;
                        break;
                    }
                }
            }
            if (hit == null) {
                i++;
                continue;
            }
            int end = i + hit.length();
            if (out == null) {
                out = new StringBuilder(len);
            }
            out.append(line, copied, i).append(replacer.replace(line.substring(i, end), hit));
            copied = end;
            i = end;
        }
        if (out == null) {
            return line;
        }
        return out.append(line, copied, len).toString();
    }

    private String scrubSites(String text) {
        if (siteRe == null) {
            return text;
        }
        String fast = replaceLiterals(text, siteIndex, Anonymizer::siteGuard, (found, lit) -> {
            st.sites++;
            return sites.get(found);
        });
        if (fast != null) {
            return fast;
        }
        // Explicit loop: MatchResult.group(String) only exists from Java 20, Matcher has it.
        Matcher m = siteRe.matcher(text);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            st.sites++;
            String key = siteHasLong ? m.group("long") : null;
            if (key == null) {
                key = m.group("short");
            }
            m.appendReplacement(sb, Matcher.quoteReplacement(sites.get(key)));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    /** Same guards as buildSiteRe: long keys not after a letter or digit; short keys only as a path segment. */
    static boolean siteGuard(String line, int start, int end, String key) {
        if (key.length() >= 4) {
            return start == 0 || !isAsciiAlnum(line.charAt(start - 1));
        }
        if (start == 0 || line.charAt(start - 1) != '/') {
            return false;
        }
        if (end == line.length() || (end == line.length() - 1 && line.charAt(end) == '\n')) {
            return true;
        }
        char c = line.charAt(end);
        return "/.?\",;:)]&#".indexOf(c) >= 0 || Character.isWhitespace(c) || Character.isSpaceChar(c);
    }

    private static boolean isAsciiAlnum(char c) {
        return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9';
    }

    private String scrubTerms(String text) {
        if (termRe == null) {
            return text;
        }
        String fast = replaceLiterals(text, termIndex, null, (found, lit) -> {
            st.terms++;
            st.termForms.add(found);
            return terms.get(found);
        });
        if (fast != null) {
            return fast;
        }
        return termRe.matcher(text).replaceAll(m -> {
            st.terms++;
            st.termForms.add(m.group(1));
            return Matcher.quoteReplacement(terms.get(m.group(1)));
        });
    }

    // ------------------------------------------------------------------ helpers

    /**
     * Splits like Python's {@code str.splitlines(keepends=True)} on text whose
     * line ends are already normalised to {@code \n}.
     */
    public static List<String> splitLines(String text) {
        List<String> out = new ArrayList<>();
        int start = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\n' || c == '\r' || c == 0x0b || c == 0x0c || c == 0x1c || c == 0x1d || c == 0x1e
                    || c == 0x85 || c == 0x2028 || c == 0x2029) {
                out.add(text.substring(start, i + 1));
                start = i + 1;
            }
        }
        if (start < text.length()) {
            out.add(text.substring(start));
        }
        return out;
    }

    static List<String> sorted(Collection<String> c) {
        List<String> l = new ArrayList<>(c);
        l.sort(null);
        return l;
    }

    static List<String> list(String... s) {
        return Arrays.asList(s);
    }
}
