# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- First Java version of the Datadog log anonymizer: IPv4/IPv6 addresses, hostnames and e-mails under listed domains, site keys, literal terms, and extra categories (see below).
- Profiles (`-p NAME`) and configuration files with `[domains]`, `[terms]`, `[without]`, `[sites]`, `[keep]` sections.
- Shared profiles in `profiles/`, checked by the build; personal profiles in `~/.config/anonymize-logs/` take precedence.
- Extra categories, ALL ON by default, with stable placeholders: Authorization headers, secrets in URLs and JSON, cookie values (names kept), session ids, user accounts (`Session user:`, `/users/...` paths), every e-mail, UUIDs. Turn one off with `--without NAME` or a `[without]` section; the legacy `[also]` / `--also` / `-a` are accepted (values are still checked) and have no effect.
- Single-argument run: output `./<name>.anonymized.<ext>` and mapping `./<name>.anonymized.map.<ext>` (mode 600), report on stderr.
- `anonymize-logs.sh` launcher, symlink-friendly.

- Jahia versions moved to `src/main/resources/jahia-versions.txt`: all released versions (7.1.0.1 to 8.2.3.2) plus the versions announced in the open `jahia-private` milestones (up to 9.0.0.0), so they are never taken for IP addresses.
- README section for the Support team: create profiles freely, anonymised logs are still not authorised for AI when the customer refused it.

- End-to-end tests of the command line (`MainTest`) and one regression test per audit finding (`AuditRegressionTest`).
- Report groups long file lists (overwritten outputs, skipped files) into one CHECK line each, with a count and a few names; the skipped line says why (previous outputs, hidden or temp files).
- Report ends with `CHECK:` lines and a `NEXT:` reminder; warns on overwritten files, already-anonymised input, a personal profile hiding the shared one, and terms that collide with placeholder words.
- Site keys are also discovered from `siteKey=` parameters.
- Jackrabbit audit lines (`jdoe@default:/…`, `jdoe@default:null`, `jdoe@null:/…`) and messages (`Login failed for user jdoe`, `Cannot find user jdoe@null`) left the user name in clear.
- `session=[ID.node2]` (atmosphere disconnect messages) and UUIDs right after a dash (`Newsletter-2026-<uuid>/`) were not replaced; ordinary words (`Session: session already started`, `for user search:`) are no longer taken for a session or an account.
- External user paths `/users/providers/<provider>/ab/cd/ef/<user>` (LDAP): the user name is replaced; `providers` was taken for the account and the real name stayed.
- The `users` extra also covers `user=[jdoe]` (org.jahia.bin.Render log) and `user=`, `username=`, `j_username=`, `login=` parameters. A Java object reference (`user=org.jahia.services.usermanager.JahiaUserImpl@e7b199f8`) is not an account and stays; a value stops before `}` or `)`.

### Changed
- Several inputs, or a directory, give one output per input (in `.` or `-o DIR`) with placeholders shared across files and one mapping `anonymize-logs.map.csv`; previous outputs are skipped. `--join` keeps the single joined output.
- A file is refused as binary only above 1 % NUL bytes: real logs can carry a few stray NUL bytes.
- The input is streamed in two passes instead of being loaded in memory: memory no longer grows with the file size (a 153 MB export runs with `-Xmx256m`); `JAVA_OPTS` is passed by the launcher. stdin is spooled to a private temp file.
- Faster: rules are skipped on lines that cannot match, terms and site keys are matched with a one-pass literal index instead of a case-insensitive alternation regex, ASCII-only patterns no longer use Unicode classes.
- Pass 2 runs on several threads (`-j N`, default: cores, max 8): a 153 MB export takes 28 s instead of 177 s. Placeholder numbers then follow the workers instead of the file order (one value, one placeholder, still); `-j 1` keeps the reproducible order.
- `-o /dev/null` (or a named pipe) is written directly, without a temp file next to it.
- Extras run before terms, so a term cannot hide a secret from its rule.
- No mapping file by default when reading stdin (use `-m FILE`).
- `-k` is repeatable; domains are normalised (`*.acme.com`, `https://acme.com/` -> `acme.com`) and invalid ones refused.
- Session ids, cookie values and account names keep their case in the mapping (`AbC` and `abc` are different values).
- The mapping file quotes values that contain a comma or a quote.

### Fixed (quality audit, 2026-11-05)
- IPv4 missed at a sentence end, in a range, after `_` or `-`, zero-padded, in AWS host names, and after a ` - ` log separator or the word `jahia` (taken for a version).
- IPv6 missed when glued to a label (`…7334Remote address:`) or right after a colon (`X-Forwarded-For:2a01:…`); same address in another case got another placeholder.
- URL-encoded e-mails and host names (`jdoe%40acme.com`, `https%3A%2F%2Facme.com`) and host names followed by `_` were not replaced.
- `--no-mails` silently turned off the `emails` extra.
- Authorization in JSON / CSV-quoted JSON / without a scheme, OAuth and camelCase secrets (`client_secret`, `refresh_token`, `accessToken`), secrets in escaped JSON or free text, credentials in URLs, `Set-Cookie` and JSON cookies were not redacted.
- Authorization and cookie values swallowed the closing quote of the CSV field, merging rows.
- A long Cookie header overflowed the stack; the e-mail and artifact rules were quadratic on long tokens.
- User and session values were cut at a capital letter (`JeanDupont` left `Dupont`); accented account names were cut; JSON `sessionId` was missed; UUIDs glued to text were missed; short site keys before `,` `)` `;` were missed.
- A section header with a comment after `[keep]` was read as a regex, so every following section was lost.
- `-o X -m X` replaced the anonymised file by the mapping.
- A quad after `name-` (`node-10.1.2.3`) was taken for an artifact version and kept everywhere on the line; it now needs a Jahia version shape, the version list, or an archive extension. Such kept quads are reported as a CHECK.
- Parameterised Authorization schemes (Digest, AWS4-HMAC-SHA256, OAuth) only had their first token redacted; every parameter is redacted now.
- Several input files were glued without a newline and repeated the CSV header.
- gzip only recognised by the `.gz` name; UTF-16 and binary input passed through unchanged; a BOM or an indented comment in `--terms-file` became part of a term.

### Fixed (compared with the earlier Python script)
- Past 762 distinct IPv4 addresses (the size of the RFC 5737 ranges), placeholders switched to `<ip-NNNN>` tokens; they now continue in `198.18.0.0/15` and stay valid IPv4 addresses.
- Compressed IPv6 addresses (`2a01:4f8::1`, `fe80::1`, `::1`) were not anonymised.
- IPv4 addresses glued to a word (`ON10.160.0.4`) were not anonymised.
