package org.jahia.support.anonymizelogs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Option -u: real values put back from the mapping. Invented data only. */
class DeanonymizerTest {

    private static final String HEADER = "# re-identification map, handle as sensitive\nkind,original,placeholder\n";

    @TempDir
    Path tmp;

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    private int run(String... args) throws IOException {
        return Main.run(args, new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(err, true, StandardCharsets.UTF_8));
    }

    private Path file(String name, String content) throws IOException {
        return Files.writeString(tmp.resolve(name), content);
    }

    private static String restore(String rows, String text) {
        return Deanonymizer.parse(HEADER + rows, "map").line(text);
    }

    private void roundTrip(String text, String... options) throws IOException {
        Files.deleteIfExists(tmp.resolve("in.anonymized.map.txt"));
        Path in = file("in.txt", text);
        Path anon = tmp.resolve("in.anonymized.txt");
        Path map = tmp.resolve("in.anonymized.map.txt");
        Path back = tmp.resolve("back.txt");
        String[] args = new String[options.length + 7];
        System.arraycopy(options, 0, args, 0, options.length);
        System.arraycopy(new String[] {"--no-config", "-q", "-o", anon.toString(), "-m", map.toString(), in.toString()},
                0, args, options.length, 7);
        assertEquals(0, run(args));
        assertNotEquals(text, Files.readString(anon), "nothing was anonymised");
        assertEquals(0, run("-u", "-q", "-m", map.toString(), "-o", back.toString(), anon.toString()));
        assertEquals(text, Files.readString(back));
    }

    @Test
    void roundTripGivesTheOriginalBack() throws IOException {
        StringBuilder sb = new StringBuilder();
        for (int i = 1; i <= 30; i++) {
            sb.append("client 10.1.2.").append(i).append(" done\n");
        }
        sb.append("node ip-10-1-2-3.eu-west-1.compute.internal and ::ffff:10.1.2.4 and 2a01:4f8::1\n")
                .append("mail jdoe@gmail.com id 3f2504e0-4f89-41d3-9a0c-0305e82c3301\n")
                .append("GET /sites/acmesite/home.html;jsessionid=ABCDEF0123456789 com.acme.forms acme2026\n")
                .append("GET /x?q=a,b&url=https://www.acme.com/y&search=https://www.acme.com/z\n");
        roundTrip(sb.toString(), "-t", "acme", "-d", "acme.com", "--all-params");
        roundTrip("client 10.1.2.3 ip-10-1-2-3 2a01:4f8::1\n", "--style", "token");
    }

    /** Every documented format, whole lines; only what the README lists as lost may differ. */
    @Test
    void everyDocumentedFormatComesBack() throws IOException {
        StringBuilder sb = new StringBuilder();
        for (String l : Files.readAllLines(Path.of("docs/formats-examples.tsv"))) {
            if (!l.isBlank() && !l.startsWith("#")) {
                sb.append(l.split("\t", 3)[2]).append('\n');
            }
        }
        Path in = file("formats.txt", sb.toString());
        for (String style : new String[] {"doc", "token"}) {
            Path anon = tmp.resolve(style + ".out");
            Path map = tmp.resolve(style + ".map");
            Path back = tmp.resolve(style + ".back");
            run("--no-config", "-q", "--paths", "--all-params", "--style", style, "-d", "acme.com", "-t", "acmecorp",
                    "-m", map.toString(), "-o", anon.toString(), in.toString());
            run("-u", "-q", "-m", map.toString(), "-o", back.toString(), anon.toString());
            java.util.List<String> before = Files.readAllLines(in);
            java.util.List<String> after = Files.readAllLines(back);
            assertEquals(before.size(), after.size());
            for (int i = 0; i < before.size(); i++) {
                if (!after.get(i).contains("<redacted>")) {
                    assertEquals(comparable(before.get(i)), comparable(after.get(i)), style + " line " + (i + 1));
                }
            }
        }
    }

    private static String comparable(String line) {
        return line.toLowerCase(java.util.Locale.ROOT).replace("%40", "@")
                .replaceAll("/[0-9a-z]{2}/[0-9a-z]{2}/[0-9a-z]{2}/", "/00/00/00/");
    }

    @Test
    void aPlaceholderIsNotReplacedInsideALongerOne() {
        String rows = "address,10.0.0.1,192.0.2.1\naddress,fe80::a,2001:db8::1\nsession,S1,session-1000\n";
        assertEquals("10.0.0.1 192.0.2.10 192.0.2.1.5 fe80::a: 2001:db8::10 S1 session-10005",
                restore(rows, "192.0.2.1 192.0.2.10 192.0.2.1.5 2001:db8::1: 2001:db8::10 session-1000 session-10005"));
        assertEquals("acme2026", restore("term,acme,term-0001\n", "term-00012026"));
    }

    @Test
    void valuesHoldingOtherPlaceholdersAreResolved() {
        String rows = "host,www.acme.com,host-0001.example.invalid\n"
                + "value,https://host-0001.example.invalid/x,value-0001\n";
        assertEquals("q=https://www.acme.com/x", restore(rows, "q=value-0001"));
        // A damaged map must not loop.
        assertEquals("value-0002", restore("value,value-0002,value-0001\nvalue,value-0001,value-0002\n", "value-0002"));
    }

    @Test
    void placeholdersAsAnAiWritesThemAreRestored() {
        String rows = "host,www.acme.com,host-0001.example.invalid\nemail,jdoe@acme.com,user-0001@example.invalid\n"
                + "account,jdoe,account-0001\naddress,10.1.2.3,192.0.2.1\n";
        assertEquals("| **www.acme.com** | `10.1.2.3` |\njdoe (jdoe@acme.com) calls www.acme.com.",
                restore(rows, "| **host-0001** | `192.0.2.1` |\nAccount-0001 (user-0001) calls Host-0001.example.invalid."));
        String others = "host-0001.acme.com myhost-0001 host-0001-b Account-0099";
        assertEquals(others, restore(rows, others));
    }

    @Test
    void theMappingOfAnotherRunIsRefused() throws IOException {
        Path a = file("a.txt", "10.1.2.3 user=jdoe\n");
        Path b = file("b.txt", "10.9.9.9 user=other\n");
        Path ma = tmp.resolve("a.map");
        Path mb = tmp.resolve("b.map");
        Path oa = tmp.resolve("a.out");
        Path back = tmp.resolve("back.txt");
        run("--no-config", "-q", "-j", "1", "-m", ma.toString(), "-o", oa.toString(), a.toString());
        run("--no-config", "-q", "-j", "1", "-m", mb.toString(), "-o", tmp.resolve("b.out").toString(), b.toString());
        Config.UsageException e = assertThrows(Config.UsageException.class,
                () -> run("-u", "-m", mb.toString(), "-o", back.toString(), oa.toString()));
        assertTrue(e.getMessage().contains("wrong mapping"), e.getMessage());
        assertFalse(Files.exists(back));
        assertEquals(0, run("-u", "-q", "-m", ma.toString(), "-o", back.toString(), oa.toString()));
        assertEquals("10.1.2.3 user=jdoe\n", Files.readString(back));
        // A mapping from before the run ids: its own placeholders work, the new ones are refused.
        assertEquals("jdoe", restore("account,jdoe,account-0001\n", "account-0001"));
        assertThrows(Config.UsageException.class, () -> restore("account,jdoe,account-0001\n", "account-k7f3-0001"));
    }

    @Test
    void placeholdersWithARunIdAreRestored() {
        String rows = "host,www.acme.com,host-k7f3-0001.example.invalid\nterm,acme,term-k7f3-0001\n"
                + "address,10.1.2.3,<ip-k7f3-0001>\n";
        assertEquals("www.acme.com acme2026 ip-10-1-2-3 host-0001",
                restore(rows, "Host-K7F3-0001 term-k7f3-00012026 ip-<ip-k7f3-0001> host-0001"));
    }

    @Test
    void runIdIsReproducibleWithOneThreadOnly() {
        Anonymizer.Settings s = new Anonymizer.Settings();
        String id = id(s, true, "x");
        assertTrue(id.matches(RunId.REGEX), id);
        assertEquals(id, id(s, true, "x"));
        s.terms.add(id); // the id never holds a term; other options, other id
        assertNotEquals(id, id(s, true, "x"));
        Set<String> random = new java.util.HashSet<>();
        for (int i = 0; i < 20; i++) {
            random.add(id(s, false, "x"));
        }
        assertTrue(random.size() > 1, random.toString());
    }

    private static String id(Anonymizer.Settings s, boolean reproducible, String line) {
        RunId r = new RunId(s, reproducible);
        r.line(line);
        return r.get(s.terms, Set.of());
    }

    @Test
    void quotedOriginalsAreRead() {
        assertEquals("[a,\"b\" $1\\]", restore("cookie,\"a,\"\"b\"\" $1\\\",cookie-0001\n", "[cookie-0001]"));
        // Re-saved by Excel: BOM and CRLF.
        assertEquals("jdoe", Deanonymizer.parse("\uFEFF" + HEADER.replace("\n", "\r\n") + "account,jdoe,account-0001\r\n", "map")
                .line("account-0001"));
    }

    @Test
    void badMapsAreRefused() {
        assertThrows(Config.UsageException.class, () -> Deanonymizer.parse("some log line\n", "map"));
        assertThrows(Config.UsageException.class, () -> Deanonymizer.parse(HEADER, "map"));
        assertThrows(Config.UsageException.class, () -> restore("account,jdoe\n", ""));
        assertThrows(Config.UsageException.class, () -> restore("account,\"jdoe,account-0001\n", ""));
        assertThrows(Config.UsageException.class,
                () -> restore("account,jdoe,account-0001\naccount,other,account-0001\n", ""));
    }

    @Test
    void outputIsPrivateAndWhatCannotBeRestoredIsReported() throws IOException {
        Path map = file("845.anonymized.map.txt", HEADER + "account,jdoe,account-0001\n");
        Path in = file("reply.txt", "account-0001 account-0099 password=<redacted>\n");
        Path o = tmp.resolve("o.txt");
        assertEquals(0, run("-u", "-m", map.toString(), "-o", o.toString(), in.toString()));
        assertEquals("jdoe account-0099 password=<redacted>\n", Files.readString(o));
        assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE), Files.getPosixFilePermissions(o));
        assertTrue(err.toString().contains("account-0099"), err.toString());
        assertTrue(err.toString().contains("<redacted>"), err.toString());
        assertEquals("", out.toString());
        assertEquals(0, run("--unanonymize", "-q", "--map=" + map, "-o", "-", in.toString()));
        assertTrue(out.toString().startsWith("jdoe "), out.toString());
    }

    @Test
    void severalFilesGoToADirectory() throws IOException {
        Path map = file("m.txt", HEADER + "account,jdoe,account-0001\n");
        Path a = file("a.anonymized.log", "a account-0001\n");
        Path b = file("b.anonymized.log", "b account-0001\n");
        Path dir = tmp.resolve("back");
        assertEquals(0, run("-u", "-q", "-m", map.toString(), "-o", dir.toString(), a.toString(), b.toString()));
        assertEquals("a jdoe\n", Files.readString(dir.resolve("a.unanonymized.log")));
        assertEquals("b jdoe\n", Files.readString(dir.resolve("b.unanonymized.log")));
    }

    @Test
    void defaultNames() {
        assertEquals("845.unanonymized.txt", Deanonymizer.defaultOutput("x/845.anonymized.txt"));
        assertEquals("reply.unanonymized.txt", Deanonymizer.defaultOutput("reply.txt"));
        assertEquals("jahia.unanonymized.log.1", Deanonymizer.defaultOutput("jahia.anonymized.log.1"));
        assertEquals("jahia.unanonymized.log-20260828", Deanonymizer.defaultOutput("jahia.anonymized.log-20260828"));
    }

    @Test
    void forgettingTheOptionDoesNotOverwriteTheMapping() throws IOException {
        Path map = file("m.txt", HEADER + "account,jdoe,account-0001\n");
        Path in = file("a.txt", "from 10.1.2.3\n");
        Path o = tmp.resolve("o.txt");
        String before = Files.readString(map);
        Config.UsageException e = assertThrows(Config.UsageException.class,
                () -> run("--no-config", "-m", map.toString(), "-o", o.toString(), in.toString()));
        assertTrue(e.getMessage().contains("-u"), e.getMessage());
        assertEquals(before, Files.readString(map));
        assertFalse(Files.exists(o));
    }

    @Test
    void unsafeOrIncompleteCommandsAreRefused() throws IOException {
        Path map = file("m.txt", HEADER + "account,jdoe,account-0001\n");
        Path in = file("a.txt", "account-0001\n");
        String before = Files.readString(map);
        assertThrows(Config.UsageException.class, () -> run("-u", in.toString()));
        assertThrows(Config.UsageException.class, () -> run("-u", "-m", map.toString()));
        assertThrows(Config.UsageException.class, () -> run("-u", "-m", tmp.resolve("none").toString(), in.toString()));
        assertThrows(Config.UsageException.class, () -> run("-u", "-m", map.toString(), tmp.resolve("none").toString()));
        assertThrows(Config.UsageException.class, () -> run("-u", "-m", map.toString(), "-o", map.toString(), in.toString()));
        assertThrows(Config.UsageException.class, () -> run("-u", "-m", map.toString(), "-o", in.toString(), in.toString()));
        assertThrows(Config.UsageException.class, () -> run("-u", "-p", "acme", "-m", map.toString(), in.toString()));
        assertEquals(before, Files.readString(map));
    }
}
