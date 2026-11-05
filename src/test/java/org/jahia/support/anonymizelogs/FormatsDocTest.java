package org.jahia.support.anonymizelogs;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * docs/FORMATS.md shows, for every example of docs/formats-examples.tsv, what the tool outputs. This test runs
 * the same examples through the engine and fails when the page no longer matches: a rule changed, so run
 * python3 docs/gen-formats.py and commit the page.
 */
class FormatsDocTest {

    @Test
    void formatsPageMatchesTheEngine() throws IOException {
        Path docs = Path.of(System.getProperty("basedir", "."), "docs");
        String page = Files.readString(docs.resolve("FORMATS.md"), StandardCharsets.UTF_8);
        List<String> missing = new ArrayList<>();
        int examples = 0;
        for (String raw : Files.readAllLines(docs.resolve("formats-examples.tsv"), StandardCharsets.UTF_8)) {
            if (raw.isBlank() || raw.startsWith("#")) {
                continue;
            }
            String before = raw.split("\t", 3)[2];
            Anonymizer.Settings s = new Anonymizer.Settings();
            s.domains.add("acme.com");
            s.terms.add("acmecorp");
            Anonymizer an = s.anonymizer(s.discoverSites(List.of(before)));
            String after = an.line(before);
            String cell = "`" + after.replace("`", "'").replace("|", "\\|") + "`";
            examples++;
            if (!page.contains(cell)) {
                missing.add(before + "  ->  " + after);
            }
        }
        assertTrue(examples > 0, "no example read");
        assertFalse(!missing.isEmpty(), "docs/FORMATS.md is out of date (run python3 docs/gen-formats.py):\n"
                + String.join("\n", missing));
    }
}
