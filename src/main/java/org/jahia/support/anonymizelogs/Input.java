package org.jahia.support.anonymizelogs;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.Charset;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.zip.GZIPInputStream;

/**
 * Streams the input files as lines, without loading them: a 4 GB export is read twice (site-key
 * discovery, then anonymisation) in constant memory, plus the longest line.
 *
 * <p>Decoding: gzip recognised by its magic bytes (whatever the file name), UTF-16 by its BOM (Excel
 * re-save), otherwise UTF-8 with replacement of bad bytes. A binary file (NUL bytes in the first 64 KB)
 * is refused: decoded as text it would come out unchanged and look anonymised.</p>
 *
 * <p>Lines keep their terminator. {@code \r\n} and {@code \r} become {@code \n}; the other separators
 * Python's {@code splitlines} knows (VT, FF, 0x1C-0x1E, NEL, U+2028, U+2029) end a line and are kept.
 * Several files are joined line by line: a missing final newline is added between two files, and the
 * Datadog CSV header repeated at the top of the next file is dropped.</p>
 */
final class Input {

    private static final int PEEK = 1 << 16;

    private Input() {
    }

    /** Receives each line, terminator included. */
    interface LineConsumer {
        void accept(String line) throws IOException;
    }

    /** Reads every file in order and hands over the joined lines. */
    static void forEachLine(List<Path> files, LineConsumer consumer) throws IOException {
        String header = null;
        String pending = null;
        for (Path f : files) {
            boolean first = true;
            try (LineReader r = new LineReader(open(f))) {
                String line;
                while ((line = r.next()) != null) {
                    if (first) {
                        first = false;
                        String bare = stripEnd(line);
                        if (header == null) {
                            header = bare;
                        } else if (bare.equals(header) && header.startsWith("Date,")) {
                            continue;
                        }
                    }
                    if (pending != null) {
                        consumer.accept(endsWithTerminator(pending) ? pending : pending + "\n");
                    }
                    pending = line;
                }
            }
        }
        if (pending != null) {
            consumer.accept(pending);
        }
    }

    /** Reads one stream, such as stdin, decoded like a file; the stream is closed. */
    static void forEachLine(InputStream in, LineConsumer consumer) throws IOException {
        try (LineReader r = new LineReader(decode("stdin", in))) {
            String line;
            while ((line = r.next()) != null) {
                consumer.accept(line);
            }
        }
    }

    static Reader open(Path f) throws IOException {
        InputStream raw = Files.newInputStream(f);
        try {
            return decode(f.toString(), raw);
        } catch (IOException | RuntimeException e) {
            raw.close(); // nothing returned: the caller cannot close it
            throw e;
        }
    }

    private static Reader decode(String f, InputStream raw) throws IOException {
        InputStream in = new BufferedInputStream(raw, PEEK);
        in.mark(2);
        int b0 = in.read();
        int b1 = in.read();
        in.reset();
        if (b0 == 0x1f && b1 == 0x8b) {
            in = new BufferedInputStream(new GZIPInputStream(in, PEEK), PEEK);
        }
        in.mark(PEEK);
        byte[] head = in.readNBytes(PEEK);
        in.reset();
        Charset cs = StandardCharsets.UTF_8;
        int skip = 0;
        if (head.length > 1 && (head[0] & 0xff) == 0xff && (head[1] & 0xff) == 0xfe) {
            cs = StandardCharsets.UTF_16LE;
            skip = 2;
        } else if (head.length > 1 && (head[0] & 0xff) == 0xfe && (head[1] & 0xff) == 0xff) {
            cs = StandardCharsets.UTF_16BE;
            skip = 2;
        } else if (head.length > 2 && (head[0] & 0xff) == 0xef && (head[1] & 0xff) == 0xbb && (head[2] & 0xff) == 0xbf) {
            skip = 3;
        }
        if (cs == StandardCharsets.UTF_8) {
            refuseBinary(f, head, skip);
        }
        for (int i = 0; i < skip; i++) {
            in.read(); // BOM; InputStream.skipNBytes is Java 12+
        }
        CharsetDecoder dec = cs.newDecoder()
                .onMalformedInput(CodingErrorAction.REPLACE)
                .onUnmappableCharacter(CodingErrorAction.REPLACE);
        return new InputStreamReader(in, dec);
    }

    /**
     * A few stray NUL bytes happen in real logs (binary content printed in a line); a binary file or a
     * UTF-16 file without BOM has many. Refuse above 1 % of the first 64 KB.
     */
    private static void refuseBinary(String f, byte[] head, int skip) {
        int nul = 0;
        for (int i = skip; i < head.length; i++) {
            if (head[i] == 0) {
                nul++;
            }
        }
        if (nul > 0 && nul * 100 > head.length - skip) {
            throw new Config.UsageException(f + " looks binary (" + nul + " NUL bytes in the first "
                    + (head.length - skip) + "): not a log export, nothing written");
        }
    }

    static boolean isSeparator(char c) {
        return c == '\n' || c == '\r' || c == 0x0b || c == 0x0c || c == 0x1c || c == 0x1d || c == 0x1e
                || c == 0x85 || c == 0x2028 || c == 0x2029;
    }

    private static boolean endsWithTerminator(String line) {
        return !line.isEmpty() && isSeparator(line.charAt(line.length() - 1));
    }

    private static String stripEnd(String line) {
        return endsWithTerminator(line) ? line.substring(0, line.length() - 1) : line;
    }

    /** Line splitter over a Reader with its own buffer (BufferedReader.readLine drops the terminator). */
    static final class LineReader implements AutoCloseable {
        private final Reader in;
        private final char[] buf = new char[PEEK];
        private int pos;
        private int len;
        private boolean eof;

        LineReader(Reader in) {
            this.in = in;
        }

        private boolean fill() throws IOException {
            if (eof) {
                return false;
            }
            len = in.read(buf);
            pos = 0;
            if (len <= 0) {
                eof = true;
                len = 0;
                return false;
            }
            return true;
        }

        String next() throws IOException {
            StringBuilder sb = null;
            while (true) {
                if (pos >= len && !fill()) {
                    return sb == null || sb.length() == 0 ? null : sb.toString();
                }
                int start = pos;
                while (pos < len && !isSeparator(buf[pos])) {
                    pos++;
                }
                if (sb == null) {
                    sb = new StringBuilder(Math.max(80, pos - start + 1));
                }
                sb.append(buf, start, pos - start);
                if (pos < len) {
                    char c = buf[pos++];
                    if (c == '\r') {
                        if (pos >= len) {
                            fill();
                        }
                        if (pos < len && buf[pos] == '\n') {
                            pos++;
                        }
                        sb.append('\n');
                    } else {
                        sb.append(c);
                    }
                    return sb.toString();
                }
            }
        }

        @Override
        public void close() throws IOException {
            in.close();
        }
    }
}
