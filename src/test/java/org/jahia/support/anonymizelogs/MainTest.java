package org.jahia.support.anonymizelogs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.List;
import java.util.Set;
import java.util.zip.GZIPOutputStream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** End-to-end behaviour of the command line: files written, refusals, report. Invented data only. */
class MainTest {

    @TempDir
    Path tmp;

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    private int run(String... args) throws IOException {
        return Main.run(args, new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(err, true, StandardCharsets.UTF_8));
    }

    private Path csv(String name, String content) throws IOException {
        return Files.writeString(tmp.resolve(name), content);
    }

    private static String withoutRunId(String text) {
        return text.replaceAll("-" + RunId.REGEX + "-(\\d{4})", "-$1");
    }

    private String s(Path p) {
        return p.toString();
    }

    @Test
    void writesAnonymisedOutputAndPrivateMap() throws IOException {
        Path in = csv("extract.csv", "Date,Host,Service,Content\n\"t\",\"h\",\"s\",\"from 10.1.2.3 jdoe@gmail.com\"\n");
        Path o = tmp.resolve("o.csv");
        Path m = tmp.resolve("m.csv");
        assertEquals(0, run("--no-config", "-o", s(o), "-m", s(m), s(in)));
        String result = Files.readString(o);
        assertFalse(result.contains("10.1.2.3") || result.contains("jdoe"), result);
        assertTrue(result.startsWith("Date,Host,Service,Content\n"), result);
        assertTrue(Files.readString(m).contains("address,10.1.2.3,192.0.2.1"));
        assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE), Files.getPosixFilePermissions(m));
        assertTrue(err.toString().contains("NEXT"), err.toString());
    }

    @Test
    void refusesTheSamePathForOutputAndMap() throws IOException {
        Path in = csv("a.csv", "x 10.1.2.3\n");
        Path same = tmp.resolve("share.csv");
        assertThrows(Config.UsageException.class, () -> run("--no-config", "-o", s(same), "-m", s(same), s(in)));
        assertFalse(Files.exists(same));
    }

    @Test
    void severalFilesKeepOneHeaderAndLineBoundaries() throws IOException {
        Path a = csv("a.csv", "Date,Host,Service,Content\n\"1\",\"h\",\"s\",\"a 10.0.0.1\"");
        Path b = csv("b.csv", "Date,Host,Service,Content\n\"2\",\"h\",\"s\",\"b 10.0.0.2\"\n");
        Path o = tmp.resolve("o.csv");
        assertEquals(0, run("--no-config", "-q", "--no-map", "--join", "-o", s(o), s(a), s(b)));
        List<String> lines = Files.readAllLines(o);
        assertEquals(3, lines.size(), lines.toString());
        assertEquals("Date,Host,Service,Content", lines.get(0));
        assertTrue(lines.get(2).startsWith("\"2\""), lines.toString());
    }

    @Test
    void stdinWritesNoMapUnlessAsked() throws IOException {
        // stdin cannot be swapped easily here: check the decision instead
        String[] d = Main.defaultOutputs("stdin.log");
        assertEquals("stdin.anonymized.map.log", d[1]);
        assertEquals(null, Main.defaultMap(new String[] {"-"}, null, false));
        assertEquals("x.map.csv", Main.defaultMap(new String[] {"-"}, "x.map.csv", false));
    }

    @Test
    void gzipDetectedByContentUtf16Decoded() throws IOException {
        Path gz = tmp.resolve("export.csv");
        try (GZIPOutputStream z = new GZIPOutputStream(Files.newOutputStream(gz))) {
            z.write("x 10.1.2.3\n".getBytes(StandardCharsets.UTF_8));
        }
        assertEquals("x 10.1.2.3\n", Main.readText(s(gz)));
        Path u16 = tmp.resolve("excel.csv");
        byte[] body = "y 10.1.2.4\n".getBytes(StandardCharsets.UTF_16LE);
        byte[] withBom = new byte[body.length + 2];
        withBom[0] = (byte) 0xFF;
        withBom[1] = (byte) 0xFE;
        System.arraycopy(body, 0, withBom, 2, body.length);
        Files.write(u16, withBom);
        assertEquals("y 10.1.2.4\n", Main.readText(s(u16)));
    }

    @Test
    void binaryInputIsRefused() throws IOException {
        Path bin = tmp.resolve("x.csv");
        Files.write(bin, new byte[] {'a', 0, 'b', 0, 'c', 0, 'd', 0});
        assertThrows(Config.UsageException.class, () -> Main.readText(s(bin)));
    }

    @Test
    void strayNulBytesInATextLogAreAccepted() throws IOException {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 2000; i++) {
            sb.append("line ").append(i).append(" from 10.1.2.3\n");
        }
        sb.insert(500, '\u0000');
        Path f = Files.writeString(tmp.resolve("j.log"), sb.toString());
        assertTrue(Main.readText(s(f)).contains("10.1.2.3"));
    }

    @Test
    void repeatedKeepAndNormalisedDomains() throws IOException {
        Path in = csv("a.csv", "127.0.0.1 10.9.9.9 192.168.1.1 www.acme.com\n");
        Path o = tmp.resolve("o.csv");
        assertEquals(0, run("--no-config", "-q", "--no-map", "-k", "^127\\.", "-k", "^192\\.168\\.", "-d", "*.acme.com",
                "-o", s(o), s(in)));
        assertEquals("127.0.0.1 192.0.2.1 192.168.1.1 host-0001.example.invalid\n", withoutRunId(Files.readString(o)));
    }

    @Test
    void termsFileIgnoresBomAndIndentedComments() throws IOException {
        Path terms = Files.writeString(tmp.resolve("t.txt"), "﻿acmecorp\n  # comment\nglobex\n");
        assertEquals(List.of("acmecorp", "globex"), Main.readList(terms));
    }

    @Test
    void reportWarnsWhenOverwritingAnExistingMap() throws IOException {
        // Default mapping name: the same command can be run again. An explicit -m is refused, see DeanonymizerTest.
        Path a = csv("a.csv", "x 10.1.2.3\n");
        Path b = csv("b.csv", "x 10.1.2.4\n");
        Path dir = tmp.resolve("out");
        run("--no-config", "-o", s(dir), s(a), s(b));
        err.reset();
        run("--no-config", "-o", s(dir), s(a), s(b));
        assertTrue(err.toString().contains("overwritten mapping"), err.toString());
    }

    @Test
    void reportGroupsLongFileLists() {
        assertEquals("1 output: a.log", Main.summary(List.of("/x/a.log"), "output"));
        assertEquals("5 files: a, b, c and 2 more", Main.summary(List.of("a", "b", "c", "d", "e"), "file"));
    }

    @Test
    void reportWarnsOnAnAlreadyAnonymisedInput() throws IOException {
        Path in = csv("extract.anonymized.csv", "x 192.0.2.1\n");
        assertEquals(0, run("--no-config", "--no-map", "-o", s(tmp.resolve("o.csv")), s(in)));
        assertTrue(err.toString().contains("already anonymised"), err.toString());
    }

    @Test
    void stdoutWriteErrorIsNotSuccess() throws IOException {
        Path in = csv("a.csv", "x 10.1.2.3\n");
        PrintStream broken = new PrintStream(new java.io.OutputStream() {
            @Override
            public void write(int b) throws IOException {
                throw new IOException("pipe closed");
            }
        }, true, StandardCharsets.UTF_8);
        assertThrows(IOException.class, () -> Main.run(new String[] {"--no-config", "-q", "--no-map", "-o", "-", s(in)},
                broken, new PrintStream(err, true, StandardCharsets.UTF_8)));
    }

    /**
     * Parallel run: same lines, same order, and the placeholders of -j 4 are a consistent renumbering of
     * those of -j 1 (one value, one placeholder, no two values sharing one).
     */
    @Test
    void parallelRunIsARenumberingOfTheSequentialOne() throws IOException {
        StringBuilder sb = new StringBuilder("Date,Host,Service,Content\n");
        for (int i = 0; i < 10000; i++) {
            sb.append("\"t").append(i).append("\",\"h\",\"s\",\"from 10.0.").append(i % 50).append('.').append(i % 7)
                    .append(" user u").append(i % 30).append("@gmail.com Session ID: S").append(i % 40)
                    .append(" cookie: a=v").append(i % 25).append("\"\n");
        }
        Path in = csv("big.csv", sb.toString());
        Path seq = tmp.resolve("seq.csv");
        Path par = tmp.resolve("par.csv");
        assertEquals(0, run("--no-config", "-q", "--no-map", "-j", "1", "-o", s(seq), s(in)));
        assertEquals(0, run("--no-config", "-q", "--no-map", "-j", "4", "-o", s(par), s(in)));
        List<String> a = Files.readAllLines(seq);
        List<String> b = Files.readAllLines(par);
        assertEquals(a.size(), b.size());
        java.util.regex.Pattern ph = java.util.regex.Pattern.compile(
                "\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|(?:user|session|cookie)-" + RunId.REGEX + "-\\d+(?:@example\\.invalid)?");
        java.util.Map<String, String> fwd = new java.util.HashMap<>();
        java.util.Map<String, String> back = new java.util.HashMap<>();
        for (int i = 0; i < a.size(); i++) {
            assertEquals(ph.matcher(a.get(i)).replaceAll("#"), ph.matcher(b.get(i)).replaceAll("#"), "line " + i);
            java.util.regex.Matcher ma = ph.matcher(a.get(i));
            java.util.regex.Matcher mb = ph.matcher(b.get(i));
            while (ma.find()) {
                assertTrue(mb.find());
                String x = ma.group();
                String y = mb.group();
                assertEquals(fwd.computeIfAbsent(x, k -> y), y, "inconsistent: " + x);
                assertEquals(back.computeIfAbsent(y, k -> x), x, "shared placeholder: " + y);
            }
        }
        // 10.0.(i % 50).(i % 7): 350 distinct addresses, so 350 distinct address placeholders on both sides
        assertEquals(350, fwd.keySet().stream().filter(k -> k.matches("\\d.*")).count());
    }

    /** Several inputs: one output each, placeholders shared across files, one mapping for all. */
    @Test
    void severalFilesGiveOneOutputEachWithSharedPlaceholders() throws IOException {
        Path logs = Files.createDirectories(tmp.resolve("logs"));
        Files.writeString(logs.resolve("jahia.log-20260828"), "day1 from 10.1.2.3 user=[jdoe]\n");
        Files.writeString(logs.resolve("jahia.log-20260829"), "day2 from 10.1.2.3 user=[jdoe] and 10.9.9.9\n");
        Files.writeString(logs.resolve("jahia.anonymized.log-20260827"), "old output 192.0.2.1\n");
        Path out = tmp.resolve("out");
        assertEquals(0, run("--no-config", "-o", s(out), s(logs)));
        assertEquals("day1 from 192.0.2.1 user=[account-0001]\n", withoutRunId(Files.readString(out.resolve("jahia.anonymized.log-20260828"))));
        assertEquals("day2 from 192.0.2.1 user=[account-0001] and 192.0.2.2\n",
                withoutRunId(Files.readString(out.resolve("jahia.anonymized.log-20260829"))));
        assertFalse(Files.exists(out.resolve("jahia.anonymized.anonymized.log-20260827")), "old output re-processed");
        assertTrue(Files.readString(out.resolve("anonymize-logs.map.csv")).contains("address,10.9.9.9,192.0.2.2"));
        assertTrue(err.toString().contains("skipped"), err.toString());
    }

    @Test
    void severalFilesWithTheSameNameAreRefused() throws IOException {
        Path n1 = Files.createDirectories(tmp.resolve("node1"));
        Path n2 = Files.createDirectories(tmp.resolve("node2"));
        Files.writeString(n1.resolve("jahia.log"), "a\n");
        Files.writeString(n2.resolve("jahia.log"), "b\n");
        assertThrows(Config.UsageException.class,
                () -> run("--no-config", "-o", s(tmp.resolve("o")), s(n1.resolve("jahia.log")), s(n2.resolve("jahia.log"))));
    }

    @Test
    void joinKeepsOneOutput() throws IOException {
        Path a = csv("a.csv", "Date,Host,Service,Content\n\"1\",\"h\",\"s\",\"a 10.0.0.1\"\n");
        Path b = csv("b.csv", "Date,Host,Service,Content\n\"2\",\"h\",\"s\",\"b 10.0.0.2\"\n");
        Path o = tmp.resolve("joined.csv");
        assertEquals(0, run("--no-config", "-q", "--no-map", "--join", "-o", s(o), s(a), s(b)));
        assertEquals(3, Files.readAllLines(o).size());
    }

    @Test
    void threadsOptionIsValidated() {
        assertThrows(Config.UsageException.class, () -> run("--no-config", "-j", "0", "x.csv"));
        assertThrows(Config.UsageException.class, () -> run("--no-config", "-j", "lots", "x.csv"));
    }

    @Test
    void keepSectionHeaderWithCommentIsStillAHeader() throws IOException {
        Path conf = Files.writeString(tmp.resolve("c.conf"),
                "[keep]\n^127\\.\n[terms]   # brands\nacmecorp\n[domains] # customer\nacme.com\n");
        Config c = Config.read(conf);
        assertEquals(List.of("^127\\."), c.get("keep"));
        assertEquals(List.of("acmecorp"), c.get("terms"));
        assertEquals(List.of("acme.com"), c.get("domains"));
    }
}
