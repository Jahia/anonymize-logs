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
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

/** Command line entry point. */
public final class Main {

    static final String PROG = "anonymize-logs";

    static final String HELP = String.join("\n",
            "usage: anonymize-logs [-p NAME | -c FILE] [options] FILE...",
            "       anonymize-logs -u -m MAPPING [-o FILE|DIR] [-q] FILE...",
            "",
            "Anonymise a Datadog log export (CSV) before sharing it.",
            "",
            "USAGE",
            "  anonymize-logs extract-2026-11-04T08_37_19.998Z.csv",
            "  anonymize-logs -p acme extract-2026-11-04T08_37_19.998Z.csv",
            "",
            "  Writes, in the CURRENT directory:",
            "    extract-2026-11-04T08_37_19.998Z.anonymized.csv      -> the file you may share",
            "    extract-2026-11-04T08_37_19.998Z.anonymized.map.csv  -> re-identification map,",
            "                                                            NEVER share it (mode 600)",
            "  and prints a report on stderr. Read the report: an anonymiser you do not",
            "  verify is worse than none.",
            "",
            "UNANONYMIZE (-u), put the real values back from the mapping",
            "  anonymize-logs -u -m 845.anonymized.map.txt ai-answer.txt",
            "",
            "  Writes ai-answer.unanonymized.txt (mode 600, real values). The input is an anonymised file or",
            "  any text that quotes the placeholders, such as the answer of an AI agent. Lost for good: <redacted> values, and the",
            "  letter case of hosts, e-mails, site keys, terms and UUIDs (restored in lower case).",
            "",
            "WHAT IS REPLACED (stable placeholders, so counts and correlations still work)",
            "  addresses  IPv4 / IPv6                 -> RFC 5737, then 198.18.0.0/15; RFC 3849",
            "  hosts      FQDNs under a listed domain  -> host-NNNN.example.invalid",
            "  e-mails    under a listed domain        -> user-NNNN@example.invalid",
            "  sites      /sites/<key> + derived names -> site-NNNN (keys discovered automatically)",
            "  terms      listed strings, anywhere     -> term-NNNN (case-insensitive, inside words)",
            "  extras     ON by default, see EXTRAS    -> session-NNNN, cookie-NNNN, account-NNNN, ...",
            "  Names also carry the id of the run, host-k7f3-0001: -u refuses the mapping of another run.",
            "",
            "CONFIGURATION FILE / PROFILES",
            "  Domains, terms and extras live in a file, so the command stays one argument.",
            "  A profile is a named file, NAME.conf, looked up in two folders:",
            "    personal  ~/.config/anonymize-logs/        ($ANONYMIZE_LOGS_HOME), wins",
            "    shared    profiles/ next to the tool (clone of anonymize-logs-profiles), kept up to date by the team",
            "  First found wins:",
            "    1. --config FILE                  any file",
            "    2. --profile NAME (-p NAME)       NAME.conf, personal then shared",
            "    3. ./anonymize-logs.conf          file in the current (case) folder",
            "    4. default.conf                   personal then shared",
            "  --list-profiles shows the profiles found. Start one with:",
            "    anonymize-logs --sample-config > profiles/acme.conf     (shared, commit it)",
            "",
            "  Format, sections with one value per line, # for comments:",
            "    [domains]          hostnames and e-mails under these suffixes are replaced",
            "    [terms]            literal strings replaced anywhere (min. 3 characters)",
            "    [without]          extra categories to turn off (all on by default)",
            "    [sites]            extra site keys not seen under /sites/",
            "    [keep]             regex of addresses never to replace, one per line",
            "    [params]           query parameters whose value is replaced, '*' as wildcard (acme_*)",
            "",
            "  Built-in domains, always added: " + String.join(", ", Anonymizer.DEFAULT_DOMAINS),
            "  Command-line -d / -t / -s / -w / -k are ADDED to the file, never replace it.",
            "",
            "EXTRAS (all on by default, --without NAME to turn one off)",
            Anonymizer.EXTRA.entrySet().stream().map(e -> String.format("  %-11s %s", e.getKey(), e.getValue()))
                    .collect(java.util.stream.Collectors.joining("\n")),
            "",
            "OPTIONS",
            "  -p, --profile NAME     use profile NAME.conf (personal folder, then profiles/)",
            "  -c, --config FILE      use this configuration file",
            "      --no-config        ignore any configuration file (built-in domains only)",
            "      --list-profiles    list the profiles found and exit",
            "      --sample-config    print an example profile and exit",
            "  -o, --out FILE|DIR     output file, - for stdout (default ./<name>.anonymized.<ext>);",
            "                         with several inputs, the output directory",
            "  -m, --map-out FILE     mapping file (default: next to the output; none for stdin);",
            "                         an existing FILE is refused; with -u, the mapping to READ (also --map)",
            "  -u, --unanonymize      put the real values back, needs -m",
            "      --no-map           do not write the mapping file",
            "  -q, --quiet            no report on stderr",
            "  -d, --domain DOMAIN    add a domain suffix; repeatable",
            "  -t, --term STRING      add a literal term; repeatable",
            "  -s, --site KEY         add a site key; repeatable",
            "  -w, --without NAME     turn an extra category off; repeatable",
            "  -k, --keep REGEX       never replace addresses matching this; repeatable",
            "      --terms-file FILE  extra terms, one per line",
            "      --join             several inputs into ONE output (default: one output per input)",
            "      --paths            also replace page and file names under /sites/<key>/ and in /cms/render URLs (seg-NNNN,",
            "                         structure and extensions kept); off by default",
            "      --all-params       replace the value of every query parameter (value-NNNN, names kept); off by default",
            "  -j, --threads N        worker threads (default: cores, max 8). With N > 1 placeholder numbers",
            "                         follow the workers, not the file order; -j 1 is reproducible",
            "      --style token      <ip-0001> instead of documentation addresses (default: doc)",
            "      --no-default-domains  do not add the built-in domains",
            "      --no-hosts / --no-mails / --no-sites   leave that category alone",
            "      --version-list FILE   extra version strings to leave alone",
            "      --no-version-list     disable the built-in Jahia versions",
            "  -h, --help             this help",
            "",
            "INPUT",
            "  Datadog Log Explorer > Export > Download as CSV (Date,Host,Service,Content).",
            "  Also: plain .log, gzip, UTF-16, - for stdin (output to stdout, no mapping unless -m FILE).",
            "  Several files or a directory: one output per input (in . or -o DIR), shared",
            "  placeholders, one mapping anonymize-logs.map.csv; previous outputs are skipped.",
            "  --join writes all inputs into one output instead.",
            "",
            "KNOWN LIMITS",
            "  Only what is listed is anonymised: a brand, hostname or person name that is",
            "  not in [domains]/[terms] stays visible. Grep the output for the customer",
            "  name before sharing. Personal names in free text are not detected.",
            "");

    /** Parsed command line. */
    static final class Args {
        List<String> files = new ArrayList<>();
        String config;
        String profile;
        boolean noConfig;
        /** Put the real values back; {@link #mapOut} is then read, not written. */
        boolean unanonymize;
        /** Options given that only make sense when anonymising. */
        List<String> anonymizeOnly = new ArrayList<>();
        boolean listProfiles;
        boolean sampleConfig;
        boolean help;
        String out;
        String mapOut;
        boolean noMap;
        boolean quiet;
        List<String> domains = new ArrayList<>();
        List<String> terms = new ArrayList<>();
        List<String> sites = new ArrayList<>();
        List<String> without = new ArrayList<>();
        List<String> keep = new ArrayList<>();
        String termsFile;
        String style = "doc";
        boolean noDefaultDomains;
        boolean noHosts;
        boolean noMails;
        boolean noSites;
        String versionList;
        boolean noVersionList;
        /** Several inputs into ONE output (the old behaviour) instead of one output per input. */
        boolean join;
        /** Replace page and file names under /sites/<key>/ too. */
        boolean paths;
        boolean allParams;
        /** Worker threads for pass 2; 1 keeps the sequential, reproducible numbering. */
        int threads = Math.max(1, Math.min(8, Runtime.getRuntime().availableProcessors()));
    }

    public static void main(String[] argv) {
        int code;
        try {
            code = run(argv, System.out, System.err);
        } catch (Config.UsageException e) {
            System.err.println(PROG + ": " + e.getMessage());
            code = 2;
        } catch (IOException e) {
            System.err.println(PROG + ": " + e.getMessage());
            code = 1;
        }
        System.exit(code);
    }

    private static final Set<String> UNANONYMIZE_OPTIONS = Set.of("-u", "--unanonymize", "-h", "--help",
            "-m", "--map", "--map-out", "-o", "--out", "-q", "--quiet", "-r", "--report");

    /** An option followed by a value; {@code name} is the spelling used, for the error messages. */
    interface ValueOption {
        void set(Args a, String name, String value);
    }

    private static final Map<String, Consumer<Args>> FLAGS = new HashMap<>();
    private static final Map<String, ValueOption> VALUE_OPTIONS = new HashMap<>();

    private static void flag(Consumer<Args> action, String... names) {
        for (String n : names) {
            FLAGS.put(n, action);
        }
    }

    private static void option(ValueOption action, String... names) {
        for (String n : names) {
            VALUE_OPTIONS.put(n, action);
        }
    }

    static {
        flag(a -> a.unanonymize = true, "-u", "--unanonymize");
        flag(a -> a.help = true, "-h", "--help");
        flag(a -> a.noConfig = true, "--no-config");
        flag(a -> a.listProfiles = true, "--list-profiles");
        flag(a -> a.sampleConfig = true, "--sample-config");
        flag(a -> a.noMap = true, "--no-map");
        flag(a -> a.quiet = true, "-q", "--quiet");
        flag(a -> a.noDefaultDomains = true, "--no-default-domains");
        flag(a -> a.noHosts = true, "--no-hosts");
        flag(a -> a.noMails = true, "--no-mails");
        flag(a -> a.noSites = true, "--no-sites");
        flag(a -> a.noVersionList = true, "--no-version-list");
        flag(a -> a.join = true, "--join");
        flag(a -> a.paths = true, "--paths");
        flag(a -> a.allParams = true, "--all-params");
        flag(a -> { }, "-r", "--report"); // report is on by default, kept for old scripts

        option((a, n, v) -> a.profile = v, "-p", "--profile");
        option((a, n, v) -> a.config = v, "-c", "--config");
        option((a, n, v) -> a.out = v, "-o", "--out");
        option((a, n, v) -> a.mapOut = v, "-m", "--map", "--map-out");
        option((a, n, v) -> a.domains.add(v), "-d", "--domain");
        option((a, n, v) -> a.terms.add(v), "-t", "--term");
        option((a, n, v) -> a.sites.add(v), "-s", "--site");
        option((a, n, v) -> a.without.add(extra(n, v)), "-w", "--without");
        option((a, n, v) -> extra(n, v), "-a", "--also"); // legacy: extras are on by default, value only checked
        option((a, n, v) -> a.keep.add(v), "-k", "--keep");
        option((a, n, v) -> a.termsFile = v, "--terms-file");
        option((a, n, v) -> a.versionList = v, "--version-list");
        option((a, n, v) -> a.threads = threads(n, v), "-j", "--threads");
        option((a, n, v) -> a.style = style(v), "--style");
    }

    private static String extra(String name, String value) {
        if (!Anonymizer.EXTRA.containsKey(value)) {
            throw new Config.UsageException(name + ": invalid choice '" + value + "', expected one of "
                    + String.join(", ", Anonymizer.EXTRA.keySet()));
        }
        return value;
    }

    private static int threads(String name, String value) {
        int n;
        try {
            n = Integer.parseInt(value);
        } catch (NumberFormatException e) {
            n = 0;
        }
        if (n < 1 || n > 64) {
            throw new Config.UsageException(name + ": expected a number of threads between 1 and 64");
        }
        return n;
    }

    private static String style(String value) {
        if (!"doc".equals(value) && !"token".equals(value)) {
            throw new Config.UsageException("--style: expected doc or token");
        }
        return value;
    }

    static Args parse(String[] argv) {
        Args a = new Args();
        boolean onlyFiles = false;
        Iterator<String> it = Arrays.asList(argv).iterator();
        while (it.hasNext()) {
            String arg = it.next();
            if (onlyFiles || "-".equals(arg) || !arg.startsWith("-")) {
                a.files.add(arg);
            } else if ("--".equals(arg)) {
                onlyFiles = true;
            } else {
                parseOption(a, arg, it);
            }
        }
        return a;
    }

    /** One option: "-x", "-x VALUE", "--long VALUE" or "--long=VALUE"; the value is taken from {@code rest}. */
    private static void parseOption(Args a, String arg, Iterator<String> rest) {
        String name = arg;
        String value = null;
        int eq = arg.indexOf('=');
        if (arg.startsWith("--") && eq > 0) {
            value = arg.substring(eq + 1);
            name = arg.substring(0, eq);
        }
        if (!UNANONYMIZE_OPTIONS.contains(name)) {
            a.anonymizeOnly.add(name);
        }
        Consumer<Args> flag = FLAGS.get(name);
        if (flag != null) {
            flag.accept(a);
            return;
        }
        if (value == null) {
            if (!rest.hasNext()) {
                throw new Config.UsageException("option " + name + " needs a value (see --help)");
            }
            value = rest.next();
        }
        ValueOption option = VALUE_OPTIONS.get(name);
        if (option == null) {
            throw new Config.UsageException("unknown option " + name + " (see --help)");
        }
        option.set(a, name, value);
    }

    /** extract.csv -> extract.anonymized.csv and extract.anonymized.map.csv, in the current directory. */
    static String[] defaultOutputs(String src) {
        String base = Paths.get(src).getFileName().toString();
        if (base.endsWith(".gz")) {
            base = base.substring(0, base.length() - 3);
        }
        int dot = base.lastIndexOf('.');
        // Python splitext: a dot that only starts the name is not an extension.
        boolean leadingDotsOnly = dot >= 0 && base.substring(0, dot).chars().allMatch(c -> c == '.');
        String stem = dot < 0 || leadingDotsOnly ? base : base.substring(0, dot);
        String ext = dot < 0 || leadingDotsOnly ? ".log" : base.substring(dot);
        return new String[] {stem + ".anonymized" + ext, stem + ".anonymized.map" + ext};
    }

    static int run(String[] argv, PrintStream stdout, PrintStream stderr) throws IOException {
        Args a = parse(argv);
        if (a.help) {
            stdout.print(HELP);
            return 0;
        }
        if (a.unanonymize) {
            if (!a.anonymizeOnly.isEmpty()) {
                throw new Config.UsageException("not usable with -u: " + String.join(", ", a.anonymizeOnly));
            }
            return Deanonymizer.run(a, stdout, stderr);
        }
        if (a.sampleConfig) {
            stdout.print(Config.SAMPLE);
            return 0;
        }
        if (a.listProfiles) {
            printProfiles(stdout);
            return 0;
        }
        anonymize(a, stdout, stderr);
        return 0;
    }

    private static void printProfiles(PrintStream stdout) {
        for (Path d : Config.profileDirs()) {
            String kind = d.equals(Config.bundledDir()) ? "shared (repository)" : "personal";
            stdout.println(kind + ": " + d + (Files.isDirectory(d) ? "" : "  (does not exist)"));
            for (String n : Config.listProfiles(d)) {
                stdout.println("  " + n);
            }
        }
        if (Config.bundledDir() == null) {
            stdout.println("shared (repository): not found");
        }
    }

    private static void anonymize(Args a, PrintStream stdout, PrintStream stderr) throws IOException {
        List<String> skipped = new ArrayList<>();
        resolveInputs(a, skipped);

        Path confPath = a.noConfig ? null : Config.find(a.config, a.profile);
        Anonymizer.Settings s = settings(a, Config.read(confPath));
        Outputs o = !a.join && a.files.size() > 1 ? outputPerInput(a) : singleOutput(a);
        checkTargets(a, o);

        // stdin can only be read once: spool it to a private temp file, then treat it as a file.
        Path spool = a.files.contains("-") ? spoolStdin() : null;
        try {
            List<Path> inputs = new ArrayList<>();
            for (String f : a.files) {
                inputs.add("-".equals(f) ? spool : Paths.get(f));
            }
            Anonymizer an = firstPass(s, inputs, a.threads);
            List<String> overwritten = o.existing();
            secondPass(o, inputs, an, a.threads, stdout);
            if (o.map != null) {
                writeMap(Paths.get(o.map), an);
            }
            if (!a.quiet) {
                new Report(an, confPath, o.label, o.map, overwritten, a.files, skipped).print(stderr);
            }
        } finally {
            if (spool != null) {
                Files.deleteIfExists(spool);
            }
        }
    }

    /** Replaces the arguments by the files they stand for; those left out are added to {@code skipped}. */
    private static void resolveInputs(Args a, List<String> skipped) throws IOException {
        if (a.config != null && a.profile != null) {
            throw new Config.UsageException("use --config or --profile, not both");
        }
        if (a.files.isEmpty()) {
            throw new Config.UsageException("give the Datadog CSV to anonymise (see --help)");
        }
        a.files = expandInputs(a.files, skipped);
        if (a.files.isEmpty()) {
            throw new Config.UsageException("no input left to anonymise" + (skipped.isEmpty() ? ""
                    : " (skipped: outputs of a previous run, hidden or temp files: " + String.join(", ", skipped) + ")"));
        }
    }

    /** The profile, plus what the command line adds to it. */
    private static Anonymizer.Settings settings(Args a, Config conf) throws IOException {
        Anonymizer.Settings s = new Anonymizer.Settings();
        s.domains.addAll(conf.get("domains"));
        s.domains.addAll(a.domains);
        s.terms.addAll(conf.get("terms"));
        s.terms.addAll(a.terms);
        s.extraSites.addAll(conf.get("sites"));
        s.extraSites.addAll(a.sites);
        s.without.addAll(conf.get("without"));
        s.without.addAll(a.without);
        s.keep.addAll(conf.get("keep"));
        s.keep.addAll(a.keep);
        s.defaultDomains = !a.noDefaultDomains;
        s.hosts = !a.noHosts;
        s.mails = !a.noMails;
        s.sites = !a.noSites;
        s.tokenStyle = "token".equals(a.style);
        s.paths = a.paths;
        s.allParams = a.allParams;
        s.params.addAll(conf.get("params"));
        if (a.noVersionList) {
            s.versions.clear();
        }
        if (a.versionList != null) {
            s.versions.addAll(readList(Paths.get(a.versionList)));
        }
        if (a.termsFile != null) {
            s.terms.addAll(readList(Paths.get(a.termsFile)));
        }
        return s;
    }

    /** Where a run writes: one file per input or a single one ("-" for stdout), and the mapping (null: none). */
    private static final class Outputs {
        private final List<String> files;
        private final String map;
        private final String label;

        Outputs(List<String> files, String map, String label) {
            this.files = files;
            this.map = map;
            this.label = label;
        }

        /** Every file written: the outputs, then the mapping. */
        List<String> targets() {
            List<String> t = new ArrayList<>(files);
            t.removeIf("-"::equals);
            if (map != null) {
                t.add(map);
            }
            return t;
        }

        List<String> existing() {
            List<String> t = targets();
            t.removeIf(f -> !Files.isRegularFile(Paths.get(f)));
            return t;
        }
    }

    private static Outputs outputPerInput(Args a) throws IOException {
        if (a.files.contains("-")) {
            throw new Config.UsageException("stdin (-) cannot be mixed with other inputs; use --join for one output");
        }
        Path outDir = Paths.get(a.out != null ? a.out : ".");
        if (Files.exists(outDir) && !Files.isDirectory(outDir)) {
            throw new Config.UsageException("with several inputs, -o names a directory (one output per input): " + a.out);
        }
        List<String> outputs = new ArrayList<>();
        Map<String, String> byName = new HashMap<>();
        for (String f : a.files) {
            String name = defaultOutputs(f)[0];
            String prev = byName.put(name, f);
            if (prev != null) {
                throw new Config.UsageException(prev + " and " + f + " would both be written to " + name
                        + ": run once per directory with its own -o DIR");
            }
            outputs.add(outDir.resolve(name).toString());
        }
        String map = a.mapOut != null ? a.mapOut : outDir.resolve("anonymize-logs.map.csv").toString();
        Files.createDirectories(outDir);
        return new Outputs(outputs, a.noMap ? null : map,
                outputs.size() + " files in " + outDir.toAbsolutePath().normalize());
    }

    private static Outputs singleOutput(Args a) {
        String first = a.files.get(0);
        String out = a.out;
        if (out == null) {
            out = "-".equals(first) ? "-" : defaultOutputs(first)[0];
        }
        return new Outputs(List.of(out), defaultMap(a.files.toArray(new String[0]), a.mapOut, a.noMap),
                "-".equals(out) ? "stdout" : out);
    }

    /** Refuses, before anything is written, a run that would destroy a file or read an input only partly. */
    private static void checkTargets(Args a, Outputs o) {
        for (String out : o.files) {
            if (o.map != null && !"-".equals(out) && absolute(out).equals(absolute(o.map))) {
                throw new Config.UsageException("--out and --map-out are the same file " + out
                        + ": the mapping would replace the anonymised output");
            }
        }
        List<String> files = new ArrayList<>(a.files);
        files.removeIf("-"::equals);
        Set<Path> sources = new HashSet<>();
        for (String f : files) {
            sources.add(absolute(f));
        }
        for (String target : o.targets()) {
            if (sources.contains(absolute(target))) {
                throw new Config.UsageException("refusing to overwrite the input file " + target);
            }
        }
        // A forgotten -u would replace the only way back to the real values. The default name can still be rewritten:
        // running the same command again is normal, and the report says so.
        if (a.mapOut != null && o.map != null && Files.isRegularFile(Paths.get(o.map))) {
            throw new Config.UsageException("the mapping " + o.map + " already exists, nothing written: add -u to put the"
                    + " real values back from it, or give another -m FILE to anonymise");
        }
        // Fail before writing anything: a partly read input that exits 0 hands you a file you believe is clean.
        for (String f : files) {
            if (!Files.isRegularFile(Paths.get(f))) {
                throw new Config.UsageException("no such file: " + f);
            }
        }
    }

    private static Path absolute(String f) {
        return Paths.get(f).toAbsolutePath().normalize();
    }

    private static Path spoolStdin() throws IOException {
        Path spool = Files.createTempFile("anonymize-logs-stdin.", ".tmp",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        try {
            Files.copy(System.in, spool, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(spool);
            throw e;
        }
        return spool;
    }

    /**
     * Pass 1, streamed: site-key discovery needs the whole input before the first line is written.
     * It also fails early on binary input and checks the input is not empty.
     */
    private static Anonymizer firstPass(Anonymizer.Settings s, List<Path> inputs, int threads) throws IOException {
        Set<String> siteKeys = new LinkedHashSet<>();
        boolean[] content = {false};
        RunId runId = new RunId(s, threads <= 1);
        Input.forEachLine(inputs, line -> {
            if (!content[0] && !line.isBlank()) {
                content[0] = true;
            }
            s.discoverSitesIn(line, siteKeys);
            runId.line(line);
        });
        if (!content[0]) {
            throw new Config.UsageException("input is empty, nothing written");
        }
        siteKeys.addAll(s.sites ? s.extraSites : List.of());
        s.runId = runId.get(s.terms, siteKeys);
        try {
            return s.anonymizer(siteKeys);
        } catch (IllegalArgumentException e) {
            throw new Config.UsageException(e.getMessage());
        }
    }

    /** Pass 2, streamed: one output per input, or all inputs into the single output. */
    private static void secondPass(Outputs o, List<Path> inputs, Anonymizer an, int threads, PrintStream stdout)
            throws IOException {
        if (o.files.size() == 1) {
            writeOutput(o.files.get(0), inputs, an, threads, stdout);
            return;
        }
        for (int i = 0; i < inputs.size(); i++) {
            writeOutput(o.files.get(i), List.of(inputs.get(i)), an, threads, stdout);
        }
    }

    /** Writes one output: stdout, a device such as /dev/null, or a file through a temp file moved into place. */
    static void writeOutput(String out, List<Path> inputs, Anonymizer an, int threads, PrintStream stdout) throws IOException {
        if ("-".equals(out)) {
            Writer w = new BufferedWriter(new OutputStreamWriter(stdout, StandardCharsets.UTF_8), 1 << 16);
            anonymiseAll(inputs, an, threads, w);
            w.flush();
            // PrintStream swallows write errors (closed pipe, full disk): a truncated output must not exit 0.
            if (stdout.checkError()) {
                throw new IOException("cannot write the output to stdout (closed pipe or full disk), the output is incomplete");
            }
            return;
        }
        Path target = Paths.get(out);
        if (Files.exists(target) && !Files.isRegularFile(target)) {
            // /dev/null, a named pipe: no temp file next to it, write directly.
            try (Writer w = new BufferedWriter(new OutputStreamWriter(Files.newOutputStream(target), StandardCharsets.UTF_8), 1 << 16)) {
                anonymiseAll(inputs, an, threads, w);
            }
            return;
        }
        // Written next to the target, then moved: a crash halfway leaves no half file that looks complete.
        Path tmp = tempNextTo(target);
        try (Writer w = new BufferedWriter(new OutputStreamWriter(Files.newOutputStream(tmp), StandardCharsets.UTF_8), 1 << 16)) {
            anonymiseAll(inputs, an, threads, w);
        } catch (IOException | RuntimeException | Error e) {
            Files.deleteIfExists(tmp);
            throw e;
        }
        Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    }

    /**
     * A directory stands for the regular files it contains (not recursive, sorted). In a directory or among
     * several arguments, outputs of a previous run (".anonymized." in the name) are skipped, so the same command
     * can be run twice; hidden and temp files of a directory too. They are listed in {@code skipped}.
     */
    static List<String> expandInputs(List<String> args, List<String> skipped) throws IOException {
        List<String> out = new ArrayList<>();
        for (String f : args) {
            if ("-".equals(f)) {
                out.add(f);
                continue;
            }
            Path p = Paths.get(f);
            List<Path> candidates = new ArrayList<>();
            if (Files.isDirectory(p)) {
                try (java.util.stream.Stream<Path> st = Files.list(p)) {
                    st.filter(Files::isRegularFile).sorted().forEach(candidates::add);
                }
            } else {
                candidates.add(p);
            }
            for (Path c : candidates) {
                String name = c.getFileName().toString();
                // A single file named explicitly is taken as asked (the report warns); in a directory or a glob
                // ("*.log" also matches the outputs of the previous run) previous outputs are skipped.
                boolean many = args.size() > 1 || Files.isDirectory(p);
                if (many && (name.contains(".anonymized.") || name.equals("anonymize-logs.map.csv"))
                        || Files.isDirectory(p) && (name.startsWith(".") || name.endsWith(".tmp"))) {
                    skipped.add(c.toString());
                } else {
                    out.add(c.toString());
                }
            }
        }
        return out;
    }

    /** Lines per batch handed to a worker, and the size that closes a batch early (lines can be 1 MB). */
    static final int BATCH_LINES = 2048;
    static final int BATCH_CHARS = 1 << 20;

    /**
     * Pass 2. With one thread, line by line. With several, lines are cut into batches, anonymised by worker
     * threads that share the placeholder pools, and written back in input order. At most 2 batches per thread
     * are in flight, so memory stays bounded whatever the input size.
     *
     * <p>Placeholder numbers then follow the order in which the workers meet the values, not the file order:
     * a value still gets one placeholder in the whole file, but host-0003 may name another host than in a
     * sequential run. {@code -j 1} gives the reproducible, file-order numbering.</p>
     */
    static void anonymiseAll(List<Path> inputs, Anonymizer an, int threads, Writer w) throws IOException {
        if (threads <= 1) {
            Input.forEachLine(inputs, line -> w.write(an.line(line)));
            return;
        }
        java.util.concurrent.ExecutorService ex = java.util.concurrent.Executors.newFixedThreadPool(threads, r -> {
            Thread t = new Thread(r, "anonymize-worker");
            t.setDaemon(true);
            return t;
        });
        List<Anonymizer> workers = java.util.Collections.synchronizedList(new ArrayList<>());
        ThreadLocal<Anonymizer> local = ThreadLocal.withInitial(() -> {
            Anonymizer x = an.worker();
            workers.add(x);
            return x;
        });
        java.util.ArrayDeque<java.util.concurrent.Future<String>> inflight = new java.util.ArrayDeque<>();
        class Batch {
            List<String> lines = new ArrayList<>();
            long chars;

            void submit() throws IOException {
                if (lines.isEmpty()) {
                    return;
                }
                List<String> b = lines;
                lines = new ArrayList<>();
                chars = 0;
                inflight.add(ex.submit(() -> {
                    Anonymizer x = local.get();
                    StringBuilder sb = new StringBuilder();
                    for (String l : b) {
                        sb.append(x.line(l));
                    }
                    return sb.toString();
                }));
                while (inflight.size() > 2 * threads) {
                    writeNext();
                }
            }

            void writeNext() throws IOException {
                try {
                    w.write(inflight.poll().get());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IOException("interrupted", e);
                } catch (java.util.concurrent.ExecutionException e) {
                    Throwable c = e.getCause();
                    if (c instanceof RuntimeException) {
                        throw (RuntimeException) c;
                    }
                    if (c instanceof Error) {
                        throw (Error) c;
                    }
                    throw new IOException(c);
                }
            }
        }
        Batch batch = new Batch();
        try {
            Input.forEachLine(inputs, line -> {
                batch.lines.add(line);
                batch.chars += line.length();
                if (batch.lines.size() >= BATCH_LINES || batch.chars >= BATCH_CHARS) {
                    batch.submit();
                }
            });
            batch.submit();
            while (!inflight.isEmpty()) {
                batch.writeNext();
            }
        } finally {
            ex.shutdownNow();
        }
        for (Anonymizer x : workers) {
            an.st.add(x.st);
        }
    }

    /** Default mapping file: next to the output, none for stdin unless asked (no stray map in the cwd). */
    static String defaultMap(String[] files, String explicit, boolean noMap) {
        if (noMap) {
            return null;
        }
        if (explicit != null) {
            return explicit;
        }
        if ("-".equals(files[0])) {
            return null;
        }
        return defaultOutputs(files[0])[1];
    }

    /** One value per line; blank lines, comments (even indented) and a UTF-8 BOM are ignored. */
    static List<String> readList(Path p) throws IOException {
        List<String> out = new ArrayList<>();
        for (String l : Files.readAllLines(p, StandardCharsets.UTF_8)) {
            String t = Config.stripBom(l).strip();
            if (!t.isEmpty() && !t.startsWith("#")) {
                out.add(t);
            }
        }
        return out;
    }

    /** Whole decoded text of one file (tests, small inputs); the run itself streams through {@link Input}. */
    static String readText(String f) throws IOException {
        StringBuilder sb = new StringBuilder();
        Input.forEachLine(List.of(Paths.get(f)), sb::append);
        return sb.toString();
    }

    static Path tempNextTo(Path target) throws IOException {
        Path dir = target.toAbsolutePath().getParent();
        return Files.createTempFile(dir, "." + target.getFileName() + ".", ".tmp");
    }

    /** Like {@link #tempNextTo}, mode 600: for a file that holds real values. */
    static Path privateTempNextTo(Path target) throws IOException {
        Path dir = target.toAbsolutePath().getParent();
        String prefix = "." + target.getFileName() + ".";
        try {
            return Files.createTempFile(dir, prefix, ".tmp",
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        } catch (UnsupportedOperationException e) {
            return Files.createTempFile(dir, prefix, ".tmp"); // non-POSIX file system (Windows)
        }
    }

    /** Created with mode 600 from the start (temp file in the same folder, then moved), not chmod-ed afterwards. */
    static void writeMap(Path p, Anonymizer an) throws IOException {
        StringBuilder sb = new StringBuilder("# re-identification map, handle as sensitive\nkind,original,placeholder\n");
        for (Map.Entry<String, Map<String, String>> kind : an.mappings().entrySet()) {
            for (Map.Entry<String, String> e : kind.getValue().entrySet()) {
                sb.append(kind.getKey()).append(',').append(csv(e.getKey())).append(',').append(csv(e.getValue())).append('\n');
            }
        }
        Path tmp = privateTempNextTo(p);
        try {
            Files.write(tmp, sb.toString().getBytes(StandardCharsets.UTF_8), StandardOpenOption.TRUNCATE_EXISTING);
            Files.move(tmp, p, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    /** RFC 4180 quoting, only when needed: a cookie value or a term may contain a comma or a quote. */
    static String csv(String v) {
        if (v.indexOf(',') < 0 && v.indexOf('"') < 0 && v.indexOf('\n') < 0) {
            return v;
        }
        return '"' + v.replace("\"", "\"\"") + '"';
    }

    /** "3 outputs: a, b, c" or "14 files: a, b, c and 11 more", with file names only. */
    static String summary(List<String> paths, String noun) {
        List<String> names = new ArrayList<>();
        for (String p : paths) {
            Path f = Paths.get(p).getFileName();
            names.add(f == null ? p : f.toString());
        }
        int shown = Math.min(3, names.size());
        String list = String.join(", ", names.subList(0, shown))
                + (names.size() > shown ? " and " + (names.size() - shown) + " more" : "");
        return names.size() + " " + noun + (names.size() > 1 ? "s" : "") + ": " + list;
    }

    /** The run summary on stderr: what was used, what was replaced, and what the engineer must check. */
    static final class Report {
        private final Anonymizer an;
        private final Path confPath;
        private final String out;
        private final String mapOut;
        private final List<String> overwritten;
        private final List<String> inputs;
        private final List<String> checks = new ArrayList<>();

        private final List<String> skipped;

        Report(Anonymizer an, Path confPath, String out, String mapOut, List<String> overwritten, List<String> inputs,
                List<String> skipped) {
            this.skipped = skipped;
            this.an = an;
            this.confPath = confPath;
            this.out = out;
            this.mapOut = mapOut;
            this.overwritten = overwritten;
            this.inputs = inputs;
        }

        void print(PrintStream e) {
            Anonymizer.Stats st = an.st;
            List<String> terms = an.settings.terms;
            Path shadowed = Config.shadowedShared(confPath);
            e.println("config      : " + (confPath == null ? "none (built-in domains only)" : confPath));
            e.println("output      : " + out);
            e.println("mapping     : " + (mapOut == null ? "not written" + ("-".equals(inputs.get(0)) ? " (stdin: use -m FILE)" : "")
                    : mapOut + "  (never share this file)"));
            e.println("run id      : " + an.settings.runId + "  (in the names: host-" + an.settings.runId + "-0001)");
            e.println("domains     : " + String.join(", ", an.domains));
            e.println("terms       : " + terms.size() + " listed");
            e.println("extras      : " + (an.settings.without.isEmpty() ? "all" : "all except " + String.join(", ", an.settings.without)));
            e.println("page names  : " + (an.settings.paths ? "replaced (--paths), " + st.paths + " paths" : "kept (use --paths to replace them)"));
            e.println();
            e.println(String.format("addresses   : %-6d distinct, %d occurrences", an.pool.map.size(), st.v4 + st.v6));
            e.println(String.format("hostnames   : %-6d distinct, %d occurrences", an.hosts.map.size(), st.hosts));
            e.println(String.format("e-mails     : %-6d distinct, %d occurrences", an.mails.map.size(), st.mails));
            e.println(String.format("site keys   : %-6d distinct, %d occurrences", an.sites.map.size(), st.sites)
                    + (an.sites.map.isEmpty() ? "" : "  (" + String.join(", ", Anonymizer.sorted(an.sites.map.keySet())) + ")"));
            e.println(String.format("terms       : %-6d distinct, %d occurrences", an.terms.map.size(), st.terms)
                    + (st.termForms.isEmpty() ? "" : "  (forms seen: " + String.join(", ", st.termForms) + ")"));
            for (Map.Entry<String, Integer> x : st.extra.entrySet()) {
                e.println(String.format("%-11s : %d", x.getKey(), x.getValue()));
            }
            e.println(String.format("versions kept: %d known, %d from an artifact name on the line, %d from context",
                    st.knownVersion, st.lineVersion, st.versionLike));
            if (st.kept > 0) {
                e.println("kept by --keep: " + st.kept);
            }

            if (terms.isEmpty()) {
                checks.add("no term listed: the customer's brand names stay visible (use -p NAME or -t TERM)");
            }
            if (!an.settings.without.isEmpty()) {
                checks.add("turned off, these values stay in the output: " + String.join(", ", an.settings.without));
            }
            if (!st.versionSamples.isEmpty()) {
                List<String> v = new ArrayList<>(st.versionSamples);
                checks.add("kept as versions from the context, NOT anonymised if one is a real address: "
                        + String.join(", ", v.subList(0, Math.min(8, v.size()))) + (v.size() > 8 ? " ..." : ""));
            }
            if (!st.lineSamples.isEmpty()) {
                List<String> v = new ArrayList<>(st.lineSamples);
                checks.add("kept as versions from an artifact name on the line, NOT anonymised if one is a real address: "
                        + String.join(", ", v.subList(0, Math.min(8, v.size()))) + (v.size() > 8 ? " ..." : ""));
            }
            if (!st.unknownShape.isEmpty()) {
                checks.add("replaced, but shaped like a Jahia version missing from the version list: "
                        + String.join(", ", st.unknownShape));
            }
            if (st.notAnIp > 0) {
                checks.add(st.notAnIp + " dotted number(s) looked like an address but are not valid, left as is");
            }
            for (String t : an.termWarnings) {
                checks.add(t);
            }
            // One line per category, not per file: with -o on the input directory every file is listed twice.
            List<String> outputsOverwritten = new ArrayList<>(overwritten);
            if (mapOut != null && outputsOverwritten.remove(mapOut)) {
                checks.add("overwritten mapping " + mapOut
                        + ": placeholders of a file you already shared may no longer match it");
            }
            if (!outputsOverwritten.isEmpty()) {
                checks.add("overwritten " + summary(outputsOverwritten, "output"));
            }
            for (String f : inputs) {
                if (f.contains(".anonymized.")) {
                    checks.add("the input " + f + " looks already anonymised: the mapping maps placeholders, not real values");
                }
            }
            if (!skipped.isEmpty()) {
                checks.add("skipped " + summary(skipped, "file") + " (outputs of a previous run, hidden or temp files)");
            }
            if (shadowed != null) {
                checks.add("your personal profile hides the shared one: " + shadowed);
            }
            e.println();
            for (String c : checks) {
                e.println("CHECK: " + c);
            }
            e.println("NEXT : grep the output for the customer's name, people's names and anything the profile does not list,"
                    + " before you share it");
        }
    }
}
