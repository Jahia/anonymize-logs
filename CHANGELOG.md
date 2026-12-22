# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Tags follow the team format `X_Y_Z`.

## [Unreleased]

## [2.0.0] - 2026-12-22

Puts the real values back into the answer of an AI agent, and hides more by default. The output format changes: read *How to upgrade*.

### How to upgrade

1. Update the tool: `git pull && mvn package`, or replace the jar with the one of the release.
2. Check the profiles: `anonymize-logs --list-profiles` must show the shared ones. If not, clone them: `git clone https://github.com/Jahia/anonymize-logs-profiles.git profiles`. **Without the profile, the customer's names stay visible in the output.**
3. Adapt the scripts that look for `host-0001`, `account-0001`…: names now carry the id of the run, `host-k7f3-0001`. Two runs give different names to the same value: to correlate several files, anonymise them in one run.
4. If you use `-m FILE`, give a new name for each run: an existing file is refused. Without `-m`, nothing changes.
5. Keep the mappings written by 1.0.0: `-u` reads them, for the files anonymised with them.
6. If you need a value that is now hidden, and know where the file goes: `-w params` or `-w urlhosts`.

### Changed

- **Breaking:** named placeholders carry the id of the run: `host-k7f3-0001.example.invalid`, `account-k7f3-0001`, `<ip-k7f3-0001>`. A placeholder cannot be mistaken for a real name, and `-u` refuses the mapping of another run. Addresses and UUIDs must stay valid and carry no id.
- **Breaking:** a mapping given with `-m` that already exists is refused instead of overwritten. The default mapping name is still rewritten on a new run.
- **More is hidden by default**, extra `params`: personal values in URLs and JSON (`q`, `search`, `firstname`, `lastname`, `phone`, `address`, `city`, `message`…) become `value-NNNN`. HTTP quality values (`accept-language: en;q=0.9`) are not touched.
- Extra `params` also covers ad and e-mail click ids (`fbclid`, `gclid`, `msclkid`, `ttclid`, `igshid`, `_hsenc`, `mc_eid`…). Campaign parameters (`utm_*`) stay.
- **More is hidden by default**, extra `urlhosts`: hosts in `http(s)://` URLs, also URL-encoded, become `host-NNNN` unless they belong to Jahia, its dependencies or the standards they use (`public-hosts.txt`, built from the Jahia code and its dependencies). Shared hosting domains are never kept.
- Extra `urlhosts` also covers host headers of request dumps, where the host has no scheme: `host:`, `x-host:`, `x-forwarded-host:`, `x-forwarded-server:`, `x-original-host:`, `cookieDomain=`.
- Shared profiles moved to the private repository `Jahia/anonymize-logs-profiles`, cloned into `profiles/` (ignored by git). The build still checks the profiles of that clone, and skips the check without it.

### Added

- Option `-u` / `--unanonymize`: puts the real values back into an anonymised file, or any text quoting its placeholders, from the mapping given with `-m`. The output is `<name>.unanonymized.<ext>`, mode 600.
- Option `--paths`: page and file names under `/sites/<key>/` and in render URLs without it (`/cms/render/live/fr/…`, also without a language: `/cms/render/live/home/…`) and in request paths of error dumps (`URL:`, `resource:`) and HTTP request lines become `seg-NNNN` (names with spaces included, in the render log's `Rendered [...]`), keeping the structure, Jahia folders, language, numbers and file extensions. Off by default.
- `--paths` also covers the path of full URLs (referers, redirects) whose host is not a public one.
- Option `--all-params` (off by default) and profile section `[params]` (names with `*` wildcards, e.g. `acme_*`): query parameter values become `value-NNNN`, names kept, a `#` in the value included (`2026#7CBRAND`, '#' used instead of '%'). Values already replaced by another rule (accounts, sessions, secrets) keep their placeholder.
- haproxy captures: IPv4-mapped IPv6 clients (`::ffff:85.12.34.56`) keep the `::ffff:` prefix and get the same placeholder as the plain IPv4; truncated addresses at the end of a capture field (`,51.103.104.|`, or `,51.103.104|` right after another address) become `ipprefix-NNNN`.
- Example profile `examples/acme.conf` (invented values), the output of `--sample-config`, kept in step by the build.

### Fixed

- Browser versions in User-Agent headers (`Chrome/99.0.100.51`) are no longer taken for IP addresses. The product token must start a User-Agent word: `/api/Mobile/10.1.2.3` or `MyVersion/10.1.2.3` still have their address replaced.
- A line with a very deep path (`--paths`) or host name, about 2000 segments, no longer stops the run with a stack overflow.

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

[Unreleased]: https://github.com/Jahia/anonymize-logs/compare/2_0_0...HEAD
[2.0.0]: https://github.com/Jahia/anonymize-logs/compare/1_0_0...2_0_0
[1.0.0]: https://github.com/Jahia/anonymize-logs/tree/1_0_0
