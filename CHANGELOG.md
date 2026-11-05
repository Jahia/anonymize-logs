# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Tags follow the team format `X_Y_Z`.

## [Unreleased]

### Added

- Extra `params` (on by default): personal values in URLs and JSON (`q`, `search`, `firstname`, `lastname`, `phone`, `address`, `city`, `message`…) become `value-NNNN`.
- Extra `urlhosts` (on by default): hosts in `http(s)://` URLs, also URL-encoded, become `host-NNNN` unless they belong to Jahia, its dependencies or the standards they use (`public-hosts.txt`, built from the Jahia code and its dependencies). Shared hosting domains are never kept.
- Option `--paths`: page and file names under `/sites/<key>/` become `seg-NNNN`, keeping the structure, Jahia folders and file extensions. Off by default.

## [1.0.0] - 2026-11-05

First release: anonymise Jahia logs and Datadog exports before they leave the customer's environment. Fixes made during development are in the git history, not here.

### Anonymisation

- Stable placeholders: one value, one placeholder, in a file and across all files of a run, so counts and correlations survive.
- IPv4 and IPv6 addresses, in every form found in real logs (sentence ends, ranges, values glued to labels by Datadog, zero-padded, AWS `ip-10-0-12-34` host names). Placeholders from never-routed ranges: RFC 5737, then `198.18.0.0/15`, and `2001:db8::/32`.
- Host names and e-mails under listed domains, also URL-encoded (`%40`, `%2F`); built-in domains `jahia.com`, `cloud.jahia.com`, `datadoghq.*`.
- Site keys found automatically in `/sites/<key>` paths and `siteKey=` parameters, replaced everywhere including derived names (`<key>-templates`, `<key>Preview`).
- Customer terms from the profile, case-insensitive, inside words.
- Extra categories, all on by default, `--without NAME` to turn one off:
  - `authz`: Authorization headers, including JSON and parameterised schemes (Digest, AWS4-HMAC, OAuth);
  - `passwords`: passwords, tokens, API keys and secrets in URLs, JSON (also escaped or CSV-quoted) and free text; credentials in URLs;
  - `cookies`: cookie and Set-Cookie values, names and attributes kept;
  - `sessions`, `jsessionid`: session ids (`Session ID:`, `sessionid=`, `session=[…]`, `;jsessionid=`, `JSESSIONID=`);
  - `users`: accounts in the render log (`user=[…]`), login forms, JCR audit lines (`jdoe@default:/…`), messages (`for user`, `find user`), user nodes and LDAP provider paths (`/users/providers/<provider>/…`);
  - `emails`: every e-mail, whatever the domain;
  - `uuids`: JCR identifiers and jExperience profile ids.
- Kept on purpose: Jahia versions (released ones and the numbered milestones, in `jahia-versions.txt`), artifact versions, built-in accounts and sites, Java package names and object references.
- Every recognised format with a real before/after example in `docs/FORMATS.md`, generated from the engine and checked by the build.

### Profiles

- One file per customer with `[domains]`, `[terms]`, `[without]`, `[sites]`, `[keep]`; `-p NAME` to use it.
- Shared profiles in `profiles/`, checked by the build; personal profiles in `~/.config/anonymize-logs/` take precedence, with a warning.

### Running it

- One command: `anonymize-logs -p acme extract.csv`, output and mapping next to it.
- A directory or several files: one output per input (`.` or `-o DIR`), placeholders shared across files, one mapping `anonymize-logs.map.csv`, previous outputs skipped; `--join` for a single output.
- Inputs: Datadog CSV exports, plain and rotated log files, gzip (detected by content), UTF-16, stdin; binary files refused.
- Large files streamed in constant memory; parallel second pass (`-j N`), about 12 minutes for 4 GB of request-heavy logs.
- Report with `CHECK:` lines for what needs a look and a `NEXT:` reminder to grep before sharing.
- Safety rails: the mapping is written with mode 600 and never replaces the output or an input; outputs are written atomically; write errors fail the run.
- Launcher `anonymize-logs.sh`, symlink-friendly, honours `JAVA_HOME` and `JAVA_OPTS`.

### Quality

- Tests for every rule, one regression test per leak found on real logs, end-to-end tests of the command line.
- SonarQube project configured in `pom.xml`; quality gate passing.

[Unreleased]: https://github.com/Jahia/anonymize-logs/compare/1_0_0...HEAD
[1.0.0]: https://github.com/Jahia/anonymize-logs/tree/1_0_0
