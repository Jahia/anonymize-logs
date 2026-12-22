package org.jahia.support.anonymizelogs;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintStream;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Option {@code -u}: puts the real values back into an anonymised file, or into any text that quotes its
 * placeholders (an analysis, a reply), from the mapping written by the anonymisation.
 *
 * <p>One pass: a regex finds whole placeholders, the mapping resolves them. Replacing the mapping rows one after
 * the other would turn 192.0.2.10 into the value of 192.0.2.1 followed by 0.</p>
 */
final class Deanonymizer {

    /** Every placeholder shape of {@link Anonymizer}: a new pool there needs its shape here. */
    private static final String NUMBER = "-(?:" + RunId.REGEX + "-)?\\d{4,}";
    private static final Pattern PLACEHOLDER = Pattern.compile(
            "(?i)(?:ip-)?<ip" + NUMBER + ">"
            + "|(?<![\\w-])ip(?:-\\d{1,3}){4}(?!\\d)"
            // same guards as Anonymizer.RE_IPV6: "X-Forwarded-For:2001:db8::1", "2001:db8::1Remote address"
            + "|(?<!\\w)(?<![0-9a-f:]:)2001:db8::[0-9a-f]{1,4}(?::[0-9a-f]{1,4}(?![0-9a-z])){0,2}(?![0-9a-f])"
            + "|(?<![\\d.])\\d{1,3}(?:\\.\\d{1,3}){3}(?!\\d|\\.\\d)"
            + "|00000000-0000-4000-8000-\\d{12}(?!\\d)"
            + "|host" + NUMBER + "\\.example\\.invalid"
            + "|user" + NUMBER + "@example\\.invalid"
            // written short by a person or an AI: "host-0001 answers 502"; not host-0001.acme.com
            + "|(?<![\\w-])(?:host|user)" + NUMBER + "(?![\\w@-]|\\.\\w)"
            + "|(?:session|cookie|account|value|seg|ipprefix|term|site)" + NUMBER);
    private static final Pattern RUN_ID = Pattern.compile("-(" + RunId.REGEX + ")-\\d{4,}");

    /** Kinds whose original was captured after other rules had run: it may hold their placeholders. */
    private static final Set<String> NESTED = Set.of("session", "cookie", "account", "value", "segment");

    private static final String COLUMNS = "kind,original,placeholder";

    private final Map<String, String> originals = new HashMap<>();
    /** Run ids of the mapping; none when it was written before the ids existed. */
    private final Set<String> runs = new HashSet<>();
    private final Set<String> used = new HashSet<>();
    private final Set<String> unknown = new LinkedHashSet<>();
    private long replaced;
    private long redacted;

    private Deanonymizer() {
    }

    // ------------------------------------------------------------------ mapping

    static Deanonymizer read(Path map) throws IOException {
        if (!Files.isRegularFile(map)) {
            throw new Config.UsageException("no such mapping file: " + map);
        }
        return parse(new String(Files.readAllBytes(map), StandardCharsets.UTF_8), map.toString());
    }

    static Deanonymizer parse(String text, String name) {
        List<List<String>> rows = Rows.of(Config.stripBom(text), name);
        int header = 0;
        while (header < rows.size() && rows.get(header).get(0).startsWith("#")) {
            header++;
        }
        if (header == rows.size() || !String.join(",", rows.get(header)).equals(COLUMNS)) {
            throw new Config.UsageException(name + " is not a mapping of " + Main.PROG + " (no '" + COLUMNS + "' line)");
        }
        Deanonymizer d = new Deanonymizer();
        Set<String> nested = new LinkedHashSet<>();
        for (List<String> row : rows.subList(header + 1, rows.size())) {
            if (row.size() > 1 || !row.get(0).isEmpty()) {
                d.add(row, nested, name);
            }
        }
        if (d.originals.isEmpty()) {
            throw new Config.UsageException(name + ": the mapping is empty");
        }
        // Resolved apart, then stored: a value already expanded is real text and must not be scanned again.
        Map<String, String> expanded = new HashMap<>();
        for (String p : nested) {
            expanded.put(p, d.expand(p, nested, new HashSet<>()));
        }
        d.originals.putAll(expanded);
        return d;
    }

    private void add(List<String> row, Set<String> nested, String name) {
        if (row.size() != 3) {
            throw new Config.UsageException(name + ": damaged mapping, expected " + COLUMNS + " on every line");
        }
        String placeholder = row.get(2);
        String previous = originals.put(placeholder, row.get(1));
        if (previous != null && !previous.equals(row.get(1))) {
            throw new Config.UsageException(name + ": " + placeholder
                    + " has two different originals, use the mapping of one run");
        }
        Matcher run = RUN_ID.matcher(placeholder);
        if (run.find()) {
            runs.add(run.group(1));
        }
        if (NESTED.contains(row.get(0))) {
            nested.add(placeholder);
        }
    }

    /** The original of a placeholder, with the placeholders it holds resolved; a loop is left as is. */
    private String expand(String placeholder, Set<String> nested, Set<String> open) {
        String original = originals.get(placeholder);
        if (!nested.contains(placeholder)) {
            return original;
        }
        open.add(placeholder);
        String result = PLACEHOLDER.matcher(original).replaceAll(m -> {
            String found = m.group().toLowerCase(Locale.ROOT);
            String key = key(found);
            boolean resolvable = key != null && !open.contains(key);
            return Matcher.quoteReplacement(resolvable
                    ? render(found, key, expand(key, nested, open)) : m.group());
        });
        open.remove(placeholder);
        return result;
    }

    /** Reads what {@link Main#csv} writes: only LF ends a row, an original may hold any other character. */
    private static final class Rows {
        private final List<List<String>> all = new ArrayList<>();
        private final StringBuilder field = new StringBuilder();
        private List<String> row = new ArrayList<>();
        private boolean quoted;
        /** The previous character closed a quoted field: another quote now means a quote inside it. */
        private boolean closed;

        static List<List<String>> of(String text, String name) {
            Rows r = new Rows();
            text.chars().forEach(c -> r.accept((char) c));
            if (r.quoted) {
                throw new Config.UsageException(name + ": damaged mapping, a quote is never closed");
            }
            if (r.field.length() > 0 || !r.row.isEmpty()) {
                r.endRow();
            }
            return r.all;
        }

        private void accept(char c) {
            if (c == '"') {
                quote();
                return;
            }
            closed = false;
            if (quoted) {
                field.append(c);
            } else if (c == ',') {
                endField();
            } else if (c == '\n') {
                endRow();
            } else {
                field.append(c);
            }
        }

        private void quote() {
            if (quoted) {
                quoted = false;
                closed = true;
                return;
            }
            quoted = closed || field.length() == 0;
            if (closed || !quoted) {
                field.append('"');
            }
            closed = false;
        }

        private void endField() {
            row.add(field.toString());
            field.setLength(0);
        }

        private void endRow() {
            int last = field.length() - 1;
            if (last >= 0 && field.charAt(last) == '\r') {
                field.setLength(last); // re-saved with CRLF
            }
            endField();
            all.add(row);
            row = new ArrayList<>();
        }
    }

    // ------------------------------------------------------------------ replacement

    /** ip-192-0-2-1 (AWS host name) and ip-&lt;ip-0001&gt; carry the placeholder of an address. */
    private static boolean isAwsForm(String found) {
        return found.startsWith("ip-");
    }

    /** The mapping key of a placeholder found in the text, or null when the mapping does not know it. */
    private String key(String found) {
        String k = found;
        if (isAwsForm(found)) {
            k = found.substring(3);
            if (!k.startsWith("<")) {
                k = k.replace('-', '.');
            }
        }
        if (originals.containsKey(k)) {
            return k;
        }
        String full = found.startsWith("host-") ? found + ".example.invalid" : found + "@example.invalid";
        if (originals.containsKey(full)) {
            return full;
        }
        // Terms and site keys are also replaced inside words: acme2026 -> term-00012026.
        if (found.startsWith("term-") || found.startsWith("site-")) {
            for (int end = found.length() - 1; end >= found.lastIndexOf('-') + 5; end--) {
                if (originals.containsKey(found.substring(0, end))) {
                    return found.substring(0, end);
                }
            }
        }
        return null;
    }

    private static String render(String found, String key, String original) {
        if (isAwsForm(found)) {
            return "ip-" + original.replace('.', '-');
        }
        return found.length() > key.length() ? original + found.substring(key.length()) : original;
    }

    String line(String line) {
        for (int i = line.indexOf("<redacted>"); i >= 0; i = line.indexOf("<redacted>", i + 1)) {
            redacted++;
        }
        return PLACEHOLDER.matcher(line).replaceAll(m -> {
            String found = m.group().toLowerCase(Locale.ROOT); // "Account-0001" at the start of a sentence
            String key = key(found);
            if (key == null) {
                notInMapping(found);
                return Matcher.quoteReplacement(m.group());
            }
            replaced++;
            used.add(key);
            return Matcher.quoteReplacement(render(found, key, originals.get(key)));
        });
    }

    /** Refuses a placeholder of another run; remembers any other one for the report. */
    private void notInMapping(String found) {
        Matcher run = RUN_ID.matcher(found);
        if (run.find() && !runs.contains(run.group(1))) {
            throw new Config.UsageException("wrong mapping: " + found + " comes from run " + run.group(1)
                    + ", the mapping is from " + (runs.isEmpty() ? "another run" : "run " + String.join(", ", runs))
                    + "; its values would be those of other logs");
        }
        // Any other address may be a real one or a version: only names are surely placeholders.
        boolean name = Character.isLetter(found.charAt(0)) && !isAwsForm(found);
        if (name || found.startsWith("<")) {
            unknown.add(found);
        }
    }

    // ------------------------------------------------------------------ command line

    /** 845.anonymized.txt -> 845.unanonymized.txt, in the current directory. */
    static String defaultOutput(String src) {
        String name = Paths.get(src).getFileName().toString();
        if (!name.contains(".anonymized.")) {
            name = Main.defaultOutputs(src)[0];
        } else if (name.endsWith(".gz")) {
            name = name.substring(0, name.length() - 3);
        }
        return name.replace(".anonymized.", ".unanonymized.");
    }

    static int run(Main.Args a, PrintStream stdout, PrintStream stderr) throws IOException {
        if (a.mapOut == null) {
            throw new Config.UsageException("-u needs the mapping of the anonymisation: -m FILE");
        }
        if (a.files.isEmpty()) {
            throw new Config.UsageException("give the file to unanonymize (see --help)");
        }
        Path map = Paths.get(a.mapOut);
        List<String> outputs = a.files.size() > 1 ? outputPerInput(a) : List.of(singleOutput(a));
        checkFiles(a.files, map, outputs);

        Deanonymizer d = read(map);
        if (a.files.size() > 1 && a.out != null) {
            Files.createDirectories(Paths.get(a.out));
        }
        for (int i = 0; i < outputs.size(); i++) {
            d.write(a.files.get(i), outputs.get(i), stdout);
        }
        if (!a.quiet) {
            d.report(a.mapOut, outputs, stderr);
        }
        return 0;
    }

    private static List<String> outputPerInput(Main.Args a) {
        if (a.files.contains("-")) {
            throw new Config.UsageException("stdin (-) cannot be mixed with other inputs");
        }
        Path dir = Paths.get(a.out != null ? a.out : ".");
        if (Files.exists(dir) && !Files.isDirectory(dir)) {
            throw new Config.UsageException("with several inputs, -o names a directory (one output per input): " + a.out);
        }
        List<String> outputs = new ArrayList<>();
        for (String f : a.files) {
            outputs.add(dir.resolve(defaultOutput(f)).toString());
        }
        return outputs;
    }

    private static String singleOutput(Main.Args a) {
        if (a.out != null) {
            return a.out;
        }
        String input = a.files.get(0);
        return "-".equals(input) ? "-" : defaultOutput(input);
    }

    /** Inputs exist, and no output replaces an input, the mapping or another output. */
    private static void checkFiles(List<String> inputs, Path map, List<String> outputs) {
        Set<Path> taken = new HashSet<>();
        taken.add(absolute(map));
        for (String f : inputs) {
            Path input = Paths.get(f);
            if (!"-".equals(f) && !Files.isRegularFile(input)) {
                throw new Config.UsageException("no such file: " + f);
            }
            taken.add(absolute(input));
        }
        for (String out : outputs) {
            if (!"-".equals(out) && !taken.add(absolute(Paths.get(out)))) {
                throw new Config.UsageException("refusing to write " + out
                        + ": it is an input, the mapping, or the output of another input");
            }
        }
    }

    private static Path absolute(Path p) {
        return p.toAbsolutePath().normalize();
    }

    private void write(String input, String out, PrintStream stdout) throws IOException {
        if ("-".equals(out)) {
            Writer w = new BufferedWriter(new OutputStreamWriter(stdout, StandardCharsets.UTF_8), 1 << 16);
            copy(input, w);
            w.flush();
            if (stdout.checkError()) {
                throw new IOException("cannot write the output to stdout (closed pipe or full disk), the output is incomplete");
            }
            return;
        }
        Path target = Paths.get(out);
        if (Files.exists(target) && !Files.isRegularFile(target)) {
            // /dev/null, a named pipe: write directly.
            try (Writer w = Files.newBufferedWriter(target, StandardCharsets.UTF_8)) {
                copy(input, w);
            }
            return;
        }
        // Real values again: mode 600 like the mapping, and no half file after a crash.
        Path tmp = Main.privateTempNextTo(target);
        try {
            try (Writer w = Files.newBufferedWriter(tmp, StandardCharsets.UTF_8)) {
                copy(input, w);
            }
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private void copy(String input, Writer w) throws IOException {
        if ("-".equals(input)) {
            Input.forEachLine(System.in, l -> w.write(line(l)));
        } else {
            Input.forEachLine(List.of(Paths.get(input)), l -> w.write(line(l)));
        }
    }

    private void report(String map, List<String> outputs, PrintStream e) {
        e.println("mapping     : " + map + "  (" + originals.size() + " placeholders)");
        for (String o : outputs) {
            e.println("output      : " + ("-".equals(o) ? "stdout" : o));
        }
        e.println(String.format("restored    : %-6d distinct, %d occurrences", used.size(), replaced));
        e.println();
        if (replaced == 0) {
            e.println("CHECK: nothing restored: is it the mapping of this file?");
        }
        if (!unknown.isEmpty()) {
            List<String> u = new ArrayList<>(unknown);
            e.println("CHECK: " + u.size() + " placeholder(s) not in the mapping, left as is: "
                    + String.join(", ", u.subList(0, Math.min(8, u.size()))) + (u.size() > 8 ? " ..." : ""));
        }
        if (redacted > 0) {
            e.println("CHECK: " + redacted + " <redacted> value(s) cannot be restored: secrets are never in the mapping");
        }
        e.println("NEXT : the output holds the real values: read it again before it goes to the customer they belong to,"
                + " never to an AI tool or anyone else");
    }
}
