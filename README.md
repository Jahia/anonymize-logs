# anonymize-logs

Anonymise a Datadog log export before you attach it to a ticket, a GitHub issue or a Slack thread.

## For the Jahia Support team

This is an internal tool of the Support team, in a private repository. Use it every time logs leave the customer's environment: a GitHub issue for R&D or Cloud, a Slack thread, a colleague, an analysis tool.

**Create a profile for every customer you work with, and do not hesitate**, in particular for the customers who asked us not to use AI on their data. A profile costs five minutes, lives in [profiles/](profiles/), and protects the customer every time someone on the team shares their logs.

**Anonymised does not mean authorised.** When a customer refused AI, or a ticket says "AI not authorized", their logs do not go to an AI tool, anonymised or not, unless the customer explicitly agreed to it. The anonymisation reduces what leaks; it does not change what the customer decided. The same applies to the customers listed in the support-desk restriction policy. Note that an AI assistant working in this repository can read `profiles/`, so the profiles themselves carry customer names to it.

Every distinct value is replaced by a stable placeholder. The same IP address always becomes the same placeholder, so counts, "distinct hosts" analysis and correlation between lines still work on the anonymised file.

Requirements: a JDK 11+ (the one you use for Jahia is fine) and Maven to build. No runtime dependency.

## Install

```bash
cd anonymize-logs
mvn package                      # builds target/anonymize-logs.jar and runs the tests
mkdir -p ~/.local/bin
ln -s "$PWD/anonymize-logs.sh" ~/.local/bin/anonymize-logs   # ~/.local/bin must be on your PATH
anonymize-logs --help
```

`anonymize-logs.sh` follows the symlink, finds the jar next to itself or in `target/`, and uses `$JAVA_HOME/bin/java` when `JAVA_HOME` is set. Without the script: `java -jar target/anonymize-logs.jar …`.

## Quick start

```bash
anonymize-logs --list-profiles                     # shared profiles of the team, in profiles/
anonymize-logs -p acme extract-2026-11-04T08_37_19.998Z.csv
```

Result in the **current directory**:

| File | What | Share it? |
|---|---|---|
| `extract-…anonymized.csv` | the anonymised logs | yes, after the checks below |
| `extract-…anonymized.map.csv` | original value → placeholder (mode 600) | **never** |

A report is printed on stderr. Read it every time.

## Which file to give it

The input is the **CSV export of the Datadog Log Explorer**:

1. Log Explorer, set the query and the time range.
2. Export → Download as CSV.
3. You get `extract-<timestamp>.csv`, with the columns `Date,Host,Service,Content`.

Datadog caps an export at 50,000 rows. Datadog writes the newest lines first, so the oldest part of the period is the one that gets cut. Check the first and last `Date` values, or `wc -l` (50,001 with the header): if the cap is reached, narrow the time range or the query and export again.

Other inputs also work: a plain `.log` file, a gzip file (recognised by its content, whatever its name), a UTF-16 file re-saved by Excel, or `-` for stdin (output to stdout, and no mapping file unless you give `-m FILE`). A binary file is refused (more than 1 % NUL bytes; a few stray NUL bytes in a text log are fine).

### Several files, a whole directory

```bash
anonymize-logs -p acme node1/                    # every file of the directory, rotated logs included
anonymize-logs -p acme -o out/ *.log             # outputs in out/
```

Each input gets its own output (`jahia.log-20260828` -> `jahia.anonymized.log-20260828`), in the current directory or in `-o DIR`. The placeholder tables are shared by all files: the same address or user keeps the same placeholder from one day or node to the next, and **one mapping file**, `anonymize-logs.map.csv`, covers them all. Outputs of a previous run (`.anonymized.` in the name) are skipped, so the same command can be run again. Two inputs with the same name (node1/jahia.log, node2/jahia.log) are refused: run once per node with its own `-o DIR`. `--join` writes all inputs into one output instead (the repeated CSV header is dropped).

## Profiles

A profile lists what is specific to one customer: its domains, brand names, environment names. It is a text file `<name>.conf`, in one of two folders:

| Folder | What |
|---|---|
| `profiles/` of this repository | **shared** profiles, maintained by the team, see [profiles/README.md](profiles/README.md) |
| `~/.config/anonymize-logs/` (or `$ANONYMIZE_LOGS_HOME`) | **personal** profiles, to try a change or for a one-off case |

A personal profile with the same name hides the shared one. When a case shows a missing term, fix the shared profile and commit it, so the next engineer gets it.

**Because of `profiles/`, this repository stays private and limited to the support team.** Never publish it as is.

New profile:

```bash
anonymize-logs --sample-config > profiles/acme.conf    # then edit it
```

```ini
# profiles/acme.conf

[domains]
# hostnames and e-mails under these suffixes are replaced
acme.com
cloudfront.net
elastic-cloud.com

[terms]
# literal strings replaced anywhere, case-insensitive, also inside longer words
acmecorp
acme
production-acme

[without]
# extra categories are ALL ON; list here only the ones to turn off

[sites]
# extra site keys, the ones under /sites/<key> are found automatically

[keep]
# regex of addresses that must stay visible, one per line
```

Which configuration is used, first found wins:

1. `--config FILE`: any file.
2. `-p NAME`: `NAME.conf`, personal folder first, then `profiles/`.
3. `./anonymize-logs.conf` in the current folder, handy in a case folder.
4. `default.conf`, personal folder first, then `profiles/`.

`anonymize-logs --list-profiles` shows both folders and their profiles. The launcher passes `profiles/` to the jar; with `java -jar target/anonymize-logs.jar` the folder is found next to the jar or one level up.

Options given on the command line (`-d`, `-t`, `-s`, `-w`, `-k`, all repeatable) are **added** to the profile, never replace it:

```bash
anonymize-logs -p acme extract.csv -t newbrand
```

### Writing good terms

- List the full brand AND its fragments: `acmecorp`, `acme`, `corp`. Logs contain `acmecorp.com`, `com.acme.forms`, `acme-newsletter`, `ACMEJahiaCloud_...`.
- Add the environment names (`production-acme`) and the module or package prefixes of the customer.
- A term must have at least 3 characters: shorter ones would shred ordinary text. For a short site key use `[sites]`, it is only matched in a path.
- Terms match inside words, so `acme` also replaces the `acme` in `com.acme.forms`. Do not add common words.

## What is replaced

| Category | Example before | After | Active |
|---|---|---|---|
| IPv4 / IPv6 | `85.12.34.56` | `192.0.2.1`, then `198.18.0.1` / `2001:db8::1` | always |
| Hostnames under a listed domain | `portal.acme.com` | `host-0001.example.invalid` | always |
| E-mails under a listed domain | `john@acme.com` | `user-0001@example.invalid` | always |
| Site keys | `/sites/acmeportal`, `acmeportal-templates` | `site-0001` | always |
| Terms | `AcmeCorp` | `term-0001` | from `[terms]` |
| Authorization header | `Authorization: Bearer eyJ…` | `Authorization: Bearer <redacted>` | extra `authz` |
| Secrets in URLs and JSON | password, token, api key or secret parameter / key | `<redacted>` | extra `passwords` |
| Cookie values (names kept) | `cookie: ppcSource=google; context-profile-id=fd0f…` | `ppcSource=cookie-0001; context-profile-id=00000000-…-000000000001` | extra `cookies` |
| Session ids | `Session ID: 107f…`, `JSESSIONID=…`, `;jsessionid=…` | `session-0001` | extras `sessions`, `jsessionid` |
| User accounts | `user=[jdoe]` (render log), `username=` / `j_username=` / `login=`, `Session user: jdoe`, `for user jdoe`, `jdoe@default:/…` (JCR audit), `/users/ab/cd/ef/jdoe`, `/users/providers/ldap/…/jdoe` | `account-0001`, `/users/00/00/00/account-0001` | extra `users` |
| Every e-mail, any domain | `x@gmail.com` | `user-0002@example.invalid` | extra `emails` |
| UUIDs (JCR ids, jExperience profile ids) | `123e4567-e89b-…` | `00000000-0000-4000-8000-000000000001` | extra `uuids` |

**Extras are all on by default.** The logs are meant to leave Jahia (ticket, GitHub, AI analysis): forgetting to ask for a session id or a visitor's e-mail must not leak it. Turn one off only when you need the value and know where the file goes: `--without uuids` or a `[without]` section. The report then says `CHECK: turned off`.

Extras use stable placeholders too: the same session, cookie, account or UUID always gets the same placeholder, so a session can still be followed across lines. Built-in accounts (`guest`, `root`, `null`, `system`, `anonymous`) stay visible. A cookie value that is a UUID or a session id joins the `uuids` or `sessions` placeholders, so it matches the same value elsewhere in the logs.

Placeholder addresses: the 762 IPv4 documentation addresses first (RFC 5737: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), then the benchmarking range `198.18.0.0/15` (RFC 2544 / 6815, never routed, 131,070 addresses), and only past that a `<ip-NNNN>` token. IPv6 uses `2001:db8::/32` (RFC 3849). Private and CGNAT ranges are never used as placeholders: the cluster's real internal addresses live there.

Built-in domains, always added: `cloud.jahia.com`, `jahia.com`, `datadoghq.eu`, `datadoghq.com`.

Left alone on purpose: Jahia versions (`8.2.2.3`, `v8.2.2.3`, `jahia-impl-8.2.2.3.jar`), Java package names, Jahia built-in sites (`systemsite`, `templates`, `all`). Site keys are found automatically, without any profile, in `/sites/<key>` paths and `siteKey=<key>` parameters, then replaced everywhere in the file, derived names included (`<key>-templates`, `<key>Preview`).

The Jahia versions list is [src/main/resources/jahia-versions.txt](src/main/resources/jahia-versions.txt): every released version plus the ones already numbered in the open milestones of `Jahia/jahia-private`. Add a version there when it is published or a new milestone appears, then `mvn package`. A version missing from the list shows up in the report under "REPLACED but shaped like a version". The flip side: a real visitor address equal to a listed version (for example `8.1.1.1`) is not anonymised; the report counts these under "known Jahia versions kept".

## How it works

1. The whole input is read first, so site keys can be discovered from every `/sites/<key>` path before anything is replaced.
2. Each line then goes through the rules in this order, the most structured first:
   e-mails (they contain a hostname) → hostnames (they can contain digits) → IP addresses → site keys → extras (authz, passwords, cookies, sessions, jsessionid, users, uuids) → terms. With `emails` on, every e-mail is replaced in the first step, before hostnames. Terms come last so that a term such as `auth` cannot hide an `Authorization:` header from its rule.
3. A dotted quad is treated as a version, not an address, when it is in the version list, appears in an artifact name on the same line (`jahia-impl-8.2.2.3.jar`, `v8.2.2.3`), or is shaped like a Jahia version (7.x, 8.x, 9.x) **and** follows `version`, `release`, `v`, `jahia`, `build` or is followed by `-word` (`8.2.2.3-SNAPSHOT`). Any other quad is an address: `from 10.1.2.3.`, `10.0.0.1-10.0.0.9`, `client_10.1.2.3`, zero-padded `010.001.002.003`, and AWS host names `ip-10-0-12-34.…`.
4. Placeholders are numbered in order of appearance and kept in memory, then written to the map file.

Two placeholders that are equal mean the same original value. Two different placeholders mean two different values. That is what keeps the file usable for analysis.

## Before you share the output

The script only anonymises what it knows. Check:

1. **The report.** `terms : 0 listed` means brand names are still there. The `kept as version-like` list must not contain a real address.
2. **A grep for the customer**, with the words you know and the ones you did not think of:
   ```bash
   grep -ciE "acme|corp|production-acme" extract-*.anonymized.csv
   ```
   0 is the expected result. Otherwise add the missing term to the profile and run again.
3. **People names, free text, URLs of third parties**: not detected. Look at a sample of the `Content` column.
4. **The map file** stays on your machine. Never attach it, never commit it.

## Command reference

```text
anonymize-logs [-p NAME | --config FILE] [options] FILE...

  -p, --profile NAME     use NAME.conf (personal folder, then profiles/)
  -c, --config FILE      use this configuration file
  --no-config            built-in domains only
  --list-profiles        list the profiles and exit
  --sample-config        print an example profile and exit
  -o, --out FILE         output file, - for stdout   (default ./<name>.anonymized.<ext>)
  -m, --map-out FILE     mapping file                (default ./<name>.anonymized.map.<ext>, none for stdin)
  --no-map               do not write the mapping
  -q, --quiet            no report
  -w, --without NAME     turn an extra category off
  -d, -t, -s, -k         add a domain, term, site, kept-address regex (repeatable)
  -j, --threads N        worker threads (default: cores, max 8); -j 1 gives reproducible numbering
  --join                 several inputs into one output (default: one output per input, shared placeholders)
  --style token          <ip-0001> instead of documentation addresses
```

`anonymize-logs --help` gives the full list.

## Quality gate

SonarQube project: `Jahia_anonymize-logs_7c07532d-a356-41df-b2f7-6d18e995afff` on sonarqube.jahia.com (key and URL are in `pom.xml`). With your own token in the environment, never on the command line:

```bash
read -rs SONAR_TOKEN && export SONAR_TOKEN
mvn clean verify sonar:sonar
```

## Project layout

| Path | What |
|---|---|
| `src/main/java/.../Main.java` | command line, input/output, report |
| `src/main/java/.../Config.java` | profile lookup and parsing |
| `src/main/java/.../Anonymizer.java` | rules, placeholders, statistics |
| `src/main/java/.../Ip.java` | strict IPv4/IPv6 parsing and formatting, no DNS |
| `src/test/java/.../AnonymizerTest.java` | cases taken from real exports |
| `src/test/java/.../AuditRegressionTest.java` | leaks found by the quality audit, one test each |
| `src/test/java/.../MainTest.java` | end to end: files written, refusals, decoding, report |
| `anonymize-logs.sh` | launcher |
| `profiles/` | shared customer profiles, private |
| `src/test/java/.../ConfigTest.java` | profile lookup, parsing, and a check that every shared profile is valid |

When a log line leaks something, add it as a test case first (`AnonymizerTest`), then fix the rule. `mvn package` refuses to build while a test fails.

`mvn package` also checks every file in `profiles/`: a term shorter than 3 characters, an unknown `[without]` value or an invalid domain fails the build.

## Large files

The input is streamed, never loaded: a first pass finds the site keys, a second pass writes the output. Memory does not grow with the file size, only with the number of distinct values replaced (the placeholder maps). A 153 MB export runs with `-Xmx256m`. For a multi-GB file with millions of distinct sessions or cookies, give the JVM more room: `JAVA_OPTS=-Xmx4g anonymize-logs …`.

The second pass runs on several threads (`-j N`, default: the number of cores, at most 8). Lines are cut into batches, anonymised in parallel with shared placeholder tables, and written back in input order. Measured on a 10-core laptop with a 153 MB export full of request dumps (4 KB lines with headers and cookies, the worst case): 28 s with `-j 8`, 177 s with `-j 1`. A 4 GB file of the same kind takes about 12 minutes; plain application logs are faster.

With more than one thread, placeholder numbers follow the order in which the workers meet the values, not the file order. A value still gets one placeholder in the whole file and two values never share one, so counts and correlations are the same; only the numbers differ from one run to the next (`host-0003` may name another host). Use `-j 1` when you need the exact same output twice, for example to compare two runs.

## Safety rails

- `-o` and `-m` cannot name the same file, and neither can name an input.
- Output and mapping are written to a temporary file next to the target, then moved: a crash leaves no half file that looks complete. A write error on stdout (closed pipe, full disk) is an error, not a success.
- Domains are normalised: `*.acme.com`, `.acme.com`, `@acme.com` and `https://acme.com/` all mean `acme.com`; something that is not a domain is refused.
- The report ends with `CHECK:` lines (no term, extras turned off, quads kept as versions, overwritten files, input already anonymised, personal profile hiding the shared one, terms that collide with placeholder words) and a `NEXT:` reminder to grep the output before sharing.
