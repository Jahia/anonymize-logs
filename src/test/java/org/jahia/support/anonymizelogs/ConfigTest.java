package org.jahia.support.anonymizelogs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ConfigTest {

    @TempDir
    Path tmp;

    @AfterEach
    void reset() {
        System.clearProperty(Config.BUNDLED_PROPERTY);
    }

    @Test
    void sharedProfileFoundThroughLauncherProperty() throws IOException {
        Path shared = Files.createDirectories(tmp.resolve("profiles"));
        Files.writeString(shared.resolve("acme.conf"), "[terms]\nacme\n");
        System.setProperty(Config.BUNDLED_PROPERTY, shared.toString());

        assertEquals(shared, Config.bundledDir());
        assertTrue(Config.listProfiles().contains("acme"));
        Path found = Config.find(null, "acme");
        assertEquals(shared.resolve("acme.conf"), found);
        assertEquals(List.of("acme"), Config.read(found).get("terms"));
    }

    @Test
    void unknownProfileListsKnownOnes() throws IOException {
        Path shared = Files.createDirectories(tmp.resolve("profiles"));
        Files.writeString(shared.resolve("acme.conf"), "[terms]\nacme\n");
        System.setProperty(Config.BUNDLED_PROPERTY, shared.toString());

        Config.UsageException e = assertThrows(Config.UsageException.class, () -> Config.find(null, "nope"));
        assertTrue(e.getMessage().contains("acme"), e.getMessage());
    }

    @Test
    void paramsSectionIsRead() throws IOException {
        Path f = tmp.resolve("p.conf");
        Files.writeString(f, "[params]\n# campaign\nacme_*\nutm_campaign\n");
        assertEquals(java.util.List.of("acme_*", "utm_campaign"), Config.read(f).get("params"));
    }

    @Test
    void profileNameMustNotBeAPath() {
        assertThrows(Config.UsageException.class, () -> Config.find(null, "../etc/x"));
    }

    @Test
    void missingSharedFolderIsIgnored() {
        System.setProperty(Config.BUNDLED_PROPERTY, tmp.resolve("absent").toString());
        assertNull(Config.bundledDir());
    }

    @Test
    void sectionsCommentsAndErrors() throws IOException {
        Path f = tmp.resolve("x.conf");
        Files.writeString(f, "# c\n[domains]\nacme.com  # inline\n[keep]\n^10\\.#x\n[without]\nuuids\n[also]\nemails\n");
        Config c = Config.read(f);
        assertEquals(List.of("acme.com"), c.get("domains"));
        assertEquals(List.of("^10\\.#x"), c.get("keep"));
        assertEquals(List.of("uuids"), c.get("without"));
        assertEquals(List.of("emails"), c.get("also"));

        Files.writeString(f, "[nope]\nx\n");
        assertThrows(Config.UsageException.class, () -> Config.read(f));
        Files.writeString(f, "acme\n");
        assertThrows(Config.UsageException.class, () -> Config.read(f));
        Files.writeString(f, "[without]\nfoo\n");
        assertThrows(Config.UsageException.class, () -> Config.read(f));
    }

    @Test
    void exampleProfileIsTheSample() throws IOException {
        // examples/acme.conf is the output of --sample-config: regenerate it when the sample changes.
        Path example = Path.of(System.getProperty("basedir", "."), "examples", "acme.conf");
        assertEquals(Config.SAMPLE, Files.readString(example));
        Config.read(example);
    }

    @Test
    void repositoryProfilesAreValid() throws IOException {
        // Every shared profile must parse and build an anonymizer (no short term, no unknown extra).
        // The profiles live in their own repository, cloned into profiles/: skipped (and reported so) without the clone.
        // basedir is set by Maven: the check must not pass silently when run from another directory
        Path shared = Path.of(System.getProperty("basedir", "."), "profiles");
        assumeTrue(Files.isDirectory(shared), "no profiles/ clone in " + shared.toAbsolutePath());
        List<String> names = Config.listProfiles(shared);
        assertFalse(names.isEmpty(), "no profile found in " + shared.toAbsolutePath());
        for (String name : names) {
            Config c = Config.read(shared.resolve(name + ".conf"));
            Anonymizer.Settings s = new Anonymizer.Settings();
            s.domains.addAll(c.get("domains"));
            s.terms.addAll(c.get("terms"));
            s.without.addAll(c.get("without"));
            s.keep.addAll(c.get("keep"));
            s.anonymizer(List.of());
        }
    }
}
