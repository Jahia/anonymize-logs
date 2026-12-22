package org.jahia.support.anonymizelogs;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.TreeSet;

/**
 * The short id carried by the named placeholders of one run (host-<b>k7f3</b>-0001), so that {@code -u} can refuse
 * the mapping of another run instead of putting back the values of another customer.
 *
 * <p>Two runs share an id only if they give the same numbering: with one thread the id is derived from the options
 * and the input; with several the numbering follows the workers and changes on every run, so the id is random.</p>
 */
final class RunId {

    /** Consonant, digit, consonant, digit: never a word, never a plain number. */
    static final String REGEX = "[b-z]\\d[b-z]\\d";

    private static final String LETTERS = "bcdfghjkmnpqrstvwxz";

    private final MessageDigest digest;
    private final boolean reproducible;

    RunId(Anonymizer.Settings s, boolean reproducible) {
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e); // every JDK has SHA-256
        }
        this.reproducible = reproducible;
        if (reproducible) {
            line(List.of(s.domains, s.terms, s.extraSites, s.without, s.keep, new TreeSet<>(s.versions), s.params,
                    s.defaultDomains, s.hosts, s.mails, s.sites, s.tokenStyle, s.paths, s.allParams).toString());
        } else {
            digest.update(new SecureRandom().generateSeed(16));
        }
    }

    /** One input line, terminator included. */
    void line(String line) {
        if (reproducible) {
            digest.update(line.getBytes(StandardCharsets.UTF_8));
        }
    }

    /** The id. It contains no term and no site key: terms are replaced last and would rewrite it. */
    String get(Collection<String> terms, Collection<String> siteKeys) {
        List<String> avoid = new ArrayList<>(terms);
        avoid.addAll(siteKeys);
        byte[] h = digest.digest();
        String id;
        int attempts = 0;
        do {
            if (++attempts > 1000) {
                throw new Config.UsageException("no run id avoids the terms and site keys given");
            }
            id = "" + letter(h[0]) + digit(h[1]) + letter(h[2]) + digit(h[3]);
            h = digest.digest(h);
        } while (containsAny(id, avoid));
        return id;
    }

    private static char letter(byte b) {
        return LETTERS.charAt((b & 0xff) % LETTERS.length());
    }

    private static int digit(byte b) {
        return (b & 0xff) % 10;
    }

    private static boolean containsAny(String id, List<String> words) {
        return words.stream().anyMatch(w -> !w.isEmpty() && id.contains(w.toLowerCase(Locale.ROOT)));
    }
}
