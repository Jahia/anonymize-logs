package org.jahia.support.anonymizelogs;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Strict IP address parsing, same rules as Python's {@code ipaddress} module.
 *
 * <p>The regexes in {@link Anonymizer} only find candidates. A candidate is replaced
 * only if it parses here, so a timestamp such as {@code 22:06:41} or a version with
 * a leading zero is left alone. {@link java.net.InetAddress} is not used: it accepts
 * forms Python rejects and may do DNS lookups.</p>
 */
final class Ip {

    private Ip() {
    }

    /** Four ASCII decimal octets, 0-255, no leading zero. */
    static boolean isIpv4(String s) {
        return parseIpv4(s) >= 0;
    }

    /** @return the address as an unsigned 32-bit value, or -1 if invalid */
    static long parseIpv4(String s) {
        String[] parts = s.split("\\.", -1);
        if (parts.length != 4) {
            return -1;
        }
        long value = 0;
        for (String p : parts) {
            if (p.isEmpty() || p.length() > 3) {
                return -1;
            }
            for (int i = 0; i < p.length(); i++) {
                char c = p.charAt(i);
                if (c < '0' || c > '9') {
                    return -1;
                }
            }
            if (p.length() > 1 && p.charAt(0) == '0') {
                return -1;
            }
            int octet = Integer.parseInt(p);
            if (octet > 255) {
                return -1;
            }
            value = (value << 8) | octet;
        }
        return value;
    }

    /** 010.001.002.003 -> 10.1.2.3 (appliance logs pad octets); other text is returned as is. */
    static String stripLeadingZeros(String s) {
        String[] parts = s.split("\\.", -1);
        if (parts.length != 4) {
            return s;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 4; i++) {
            String p = parts[i].replaceFirst("^0+(?=\\d)", "");
            sb.append(i == 0 ? "" : ".").append(p);
        }
        return sb.toString();
    }

    /** IPv6 without scope id, embedded IPv4 tail allowed. */
    static boolean isIpv6(String s) {
        if (s.isEmpty()) {
            return false;
        }
        List<String> parts = new ArrayList<>(Arrays.asList(s.split(":", -1)));
        if (parts.size() < 3) {
            return false;
        }
        String last = parts.get(parts.size() - 1);
        if (last.indexOf('.') >= 0) {
            if (!isIpv4(last)) {
                return false;
            }
            parts.remove(parts.size() - 1);
            parts.add("0");
            parts.add("0");
        }
        if (parts.size() > 9) {
            return false;
        }
        int skip = -1;
        for (int i = 1; i < parts.size() - 1; i++) {
            if (parts.get(i).isEmpty()) {
                if (skip >= 0) {
                    return false;
                }
                skip = i;
            }
        }
        int hi;
        int lo;
        if (skip >= 0) {
            hi = skip;
            lo = parts.size() - skip - 1;
            if (parts.get(0).isEmpty()) {
                hi--;
                if (hi != 0) {
                    return false;
                }
            }
            if (parts.get(parts.size() - 1).isEmpty()) {
                lo--;
                if (lo != 0) {
                    return false;
                }
            }
            if (8 - (hi + lo) < 1) {
                return false;
            }
        } else {
            if (parts.size() != 8 || parts.get(0).isEmpty() || parts.get(7).isEmpty()) {
                return false;
            }
            hi = parts.size();
            lo = 0;
        }
        for (int i = 0; i < hi; i++) {
            if (!isHextet(parts.get(i))) {
                return false;
            }
        }
        for (int i = parts.size() - lo; i < parts.size(); i++) {
            if (!isHextet(parts.get(i))) {
                return false;
            }
        }
        return true;
    }

    private static boolean isHextet(String p) {
        if (p.isEmpty() || p.length() > 4) {
            return false;
        }
        for (int i = 0; i < p.length(); i++) {
            if (Character.digit(p.charAt(i), 16) < 0 || p.charAt(i) > 'f') {
                return false;
            }
        }
        return true;
    }

    static String formatIpv4(long v) {
        return ((v >> 24) & 0xff) + "." + ((v >> 16) & 0xff) + "." + ((v >> 8) & 0xff) + "." + (v & 0xff);
    }

    /** RFC 5952 text form, as Python prints it: lower case, longest zero run (2+) as "::". */
    static String formatIpv6(BigInteger value) {
        int[] g = new int[8];
        for (int i = 7; i >= 0; i--) {
            g[i] = value.and(BigInteger.valueOf(0xffff)).intValue();
            value = value.shiftRight(16);
        }
        int bestStart = -1;
        int bestLen = 0;
        for (int i = 0; i < 8; ) {
            if (g[i] == 0) {
                int j = i;
                while (j < 8 && g[j] == 0) {
                    j++;
                }
                if (j - i > bestLen) {
                    bestStart = i;
                    bestLen = j - i;
                }
                i = j;
            } else {
                i++;
            }
        }
        if (bestLen < 2) {
            bestStart = -1;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            if (i == bestStart) {
                sb.append(i == 0 ? "::" : ":");
                i += bestLen - 1;
                continue;
            }
            sb.append(Integer.toHexString(g[i]));
            if (i < 7) {
                sb.append(':');
            }
        }
        return sb.toString();
    }
}
