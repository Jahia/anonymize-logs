package org.jahia.support.anonymizelogs;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Profile / configuration file: sections with one value per line, '#' comments.
 *
 * <pre>
 * [domains]   hostnames and e-mails under these suffixes
 * [terms]     literal strings replaced anywhere
 * [without]   extra categories to turn off (all are on by default)
 * [also]      legacy, accepted and ignored: extras are on by default
 * [sites]     extra site keys
 * [keep]      regex of addresses never to replace
 * [params]    query parameter names whose value is replaced, '*' as wildcard (acme_*)
 * </pre>
 */
final class Config {

    static final List<String> SECTIONS = List.of("domains", "terms", "without", "also", "sites", "keep", "params");

    final Path path;
    final Map<String, List<String>> values = new LinkedHashMap<>();

    private Config(Path path) {
        this.path = path;
        for (String s : SECTIONS) {
            values.put(s, new ArrayList<>());
        }
    }

    List<String> get(String section) {
        return values.get(section);
    }

    static Config empty() {
        return new Config(null);
    }

    /** Profile folder: $ANONYMIZE_LOGS_HOME or ~/.config/anonymize-logs. */
    /** System property set by anonymize-logs.sh to the profiles/ folder next to it. */
    static final String BUNDLED_PROPERTY = "anonymize.logs.profiles";

    /** Personal profile folder: $ANONYMIZE_LOGS_HOME or ~/.config/anonymize-logs. Wins over the shared one. */
    static Path profileDir() {
        String env = System.getenv("ANONYMIZE_LOGS_HOME");
        if (env != null && !env.isEmpty()) {
            return Paths.get(env);
        }
        return Paths.get(System.getProperty("user.home"), ".config", "anonymize-logs");
    }

    /**
     * Shared profile folder, profiles/ (clone of the profiles repository): given by the launcher, else found
     * next to the jar or one level up (target/anonymize-logs.jar). Null when absent.
     */
    static Path bundledDir() {
        String prop = System.getProperty(BUNDLED_PROPERTY);
        if (prop != null && !prop.isEmpty()) {
            Path p = Paths.get(prop);
            return Files.isDirectory(p) ? p : null;
        }
        try {
            // target/anonymize-logs.jar or target/classes: look in target/ and in the project root.
            Path here = Paths.get(Config.class.getProtectionDomain().getCodeSource().getLocation().toURI()).getParent();
            for (int i = 0; i < 2 && here != null; i++, here = here.getParent()) {
                Path p = here.resolve("profiles");
                if (Files.isDirectory(p)) {
                    return p;
                }
            }
        } catch (Exception e) {
            // no code source (unusual class loader): no shared profiles
        }
        return null;
    }

    /** Folders searched for -p NAME, in order. */
    static List<Path> profileDirs() {
        List<Path> dirs = new ArrayList<>();
        dirs.add(profileDir());
        Path b = bundledDir();
        if (b != null && !b.toAbsolutePath().normalize().equals(profileDir().toAbsolutePath().normalize())) {
            dirs.add(b);
        }
        return dirs;
    }

    static List<String> listProfiles(Path d) {
        if (d == null || !Files.isDirectory(d)) {
            return List.of();
        }
        try (Stream<Path> s = Files.list(d)) {
            return s.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith(".conf"))
                    .map(n -> n.substring(0, n.length() - 5))
                    .sorted()
                    .collect(Collectors.toList());
        } catch (IOException e) {
            return List.of();
        }
    }

    /** All profile names, personal and shared, without duplicates. */
    static List<String> listProfiles() {
        return profileDirs().stream().flatMap(d -> listProfiles(d).stream()).distinct().sorted()
                .collect(Collectors.toList());
    }

    private static Path inProfileDirs(String name) {
        for (Path d : profileDirs()) {
            Path p = d.resolve(name + ".conf");
            if (Files.isRegularFile(p)) {
                return p;
            }
        }
        return null;
    }

    /**
     * First found wins: explicit file, named profile (personal folder, then the
     * shared profiles/), ./anonymize-logs.conf, then a "default" profile.
     * Returns null when none applies.
     */
    static Path find(String explicit, String profile) {
        if (explicit != null) {
            Path p = Paths.get(explicit);
            if (!Files.isRegularFile(p)) {
                throw new UsageException("no such config file: " + explicit);
            }
            return p;
        }
        if (profile != null) {
            if (profile.contains("/") || profile.contains("\\") || profile.startsWith(".")) {
                throw new UsageException("profile name '" + profile + "' must be a plain name, use --config for a path");
            }
            Path p = inProfileDirs(profile);
            if (p == null) {
                List<String> known = listProfiles();
                throw new UsageException("no profile '" + profile + "' in " + profileDirs() + ". Known: "
                        + (known.isEmpty() ? "none" : String.join(", ", known)));
            }
            return p;
        }
        Path local = Paths.get("anonymize-logs.conf");
        if (Files.isRegularFile(local)) {
            return local;
        }
        return inProfileDirs("default");
    }

    static Config read(Path path) throws IOException {
        Config c = new Config(path);
        if (path == null) {
            return c;
        }
        String section = null;
        int n = 0;
        for (String raw0 : Files.readAllLines(path, StandardCharsets.UTF_8)) {
            String raw = n == 0 ? stripBom(raw0) : raw0;
            n++;
            String trimmed = raw.strip();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }
            // A section header may carry a comment in every section, [keep] included: "[terms]  # brands".
            // Only [letters] is a header, so a [keep] regex such as [0-9a-f:] stays a value.
            String header = stripComment(raw).strip();
            if (header.matches("\\[\\s*[A-Za-z]+\\s*\\]")) {
                section = header.substring(1, header.length() - 1).strip().toLowerCase(Locale.ROOT);
                if (!SECTIONS.contains(section)) {
                    throw new UsageException(path + ":" + n + ": unknown section [" + section + "], expected one of "
                            + String.join(", ", SECTIONS));
                }
                continue;
            }
            // A regex in [keep] may contain '#': no inline comment there.
            String line = "keep".equals(section) ? trimmed : header;
            if (line.isEmpty()) {
                continue;
            }
            if (section == null) {
                throw new UsageException(path + ":" + n + ": value outside a section: '" + line + "'");
            }
            c.values.get(section).add(line);
        }
        for (String sec : List.of("without", "also")) {
            for (String x : c.get(sec)) {
                if (!Anonymizer.EXTRA.containsKey(x)) {
                    throw new UsageException(path + ": unknown [" + sec + "] value '" + x + "', expected one of "
                            + String.join(", ", Anonymizer.EXTRA.keySet()));
                }
            }
        }
        return c;
    }

    static String stripBom(String s) {
        return s.startsWith("\uFEFF") ? s.substring(1) : s;
    }

    /** When the profile in use is a personal one that hides a shared profile of the same name. */
    static Path shadowedShared(Path used) {
        if (used == null || !used.toAbsolutePath().startsWith(profileDir().toAbsolutePath())) {
            return null;
        }
        Path b = bundledDir();
        if (b == null) {
            return null;
        }
        Path shared = b.resolve(used.getFileName().toString());
        return Files.isRegularFile(shared) ? shared : null;
    }

    private static String stripComment(String s) {
        int i = s.indexOf('#');
        return i < 0 ? s : s.substring(0, i);
    }

    static final String SAMPLE = String.join("\n",
            "# anonymize-logs configuration, one value per line, # starts a comment.",
            "# Save as profiles/<profile>.conf (shared: commit it in the profiles repository) and use -p <profile>.",
            "# A personal copy in ~/.config/anonymize-logs/ hides the shared one: only for trying a change.",
            "# REPLACE every value below: they are examples, not defaults.",
            "",
            "[domains]",
            "# Hostnames and e-mails under these suffixes become host-NNNN / user-NNNN.",
            "acme.com",
            "cloudfront.net",
            "elastic-cloud.com",
            "",
            "[terms]",
            "# Literal strings replaced anywhere, case-insensitive, also inside longer words.",
            "# List the brand AND its fragments: acmecorp, acme, corp-newsletter.",
            "acme",
            "production-acme",
            "",
            "[without]",
            "# Extra categories are ALL ON by default. List here only the ones to turn off,",
            "# and only if you know the logs will not leave Jahia. Categories:",
            "#   " + String.join(", ", Anonymizer.EXTRA.keySet()),
            "",
            "[sites]",
            "# Extra site keys. Keys seen under /sites/<key> are found automatically.",
            "",
            "[keep]",
            "# Regex of addresses that must stay visible, e.g. ^10\\.",
            "",
            "[params]",
            "# Query parameters whose value becomes value-NNNN, '*' as wildcard (campaign tracking, for example).",
            "# acme_*",
            "# utm_campaign",
            "");

    /** Bad input from the user: printed without a stack trace, exit code 2. */
    static final class UsageException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        UsageException(String message) {
            super(message);
        }
    }
}
