# anonymize-logs

Anonymise Jahia logs and Datadog exports before they leave the customer's environment: a ticket, a GitHub issue for R&D or Cloud, a Slack thread, a colleague.

Every distinct value is replaced by a **stable placeholder**: the same IP address, user or session always becomes the same placeholder, in one file and across all the files of a run. Counts, "distinct users" analysis and correlation between lines still work on the anonymised output.

> **Internal tool of the Jahia Support team.** Customer profiles are not in this repository: they live in the private repository `Jahia/anonymize-logs-profiles`, cloned into `profiles/` (ignored by git here). Never commit a profile to this repository.
>
> **Anonymised does not mean authorised.** When a customer refused AI, or a ticket says "AI not authorized", their logs do not go to an AI tool, anonymised or not, unless the customer explicitly agreed. Anonymisation reduces what leaks; it does not change what the customer decided. The same applies to the customers of the support-desk restriction policy. An AI assistant working in this folder can read the `profiles/` clone, so the profiles themselves carry customer names to it.

**Contents**
[Use it](#use-it) · [Before you share](#before-you-share) · [Profiles](#profiles) · [What is replaced](#what-is-replaced) · [Inputs](#inputs) · [Command reference](#command-reference) · [For maintainers](#for-maintainers) · [Recognised formats](docs/FORMATS.md)

## Use it

### Install, once

Requirements: a JDK 11+ (the one you use for Jahia is fine) and Maven. No runtime dependency.

```bash
git clone https://github.com/Jahia/anonymize-logs.git && cd anonymize-logs
git clone https://github.com/Jahia/anonymize-logs-profiles.git profiles
mvn package
mkdir -p ~/.local/bin && ln -sf "$PWD/anonymize-logs.sh" ~/.local/bin/anonymize-logs
anonymize-logs --list-profiles
```

`~/.local/bin` must be on your `PATH`; if `anonymize-logs` is not found, add `export PATH="$HOME/.local/bin:$PATH"` to `~/.zshrc` and open a new terminal.

`git pull && mvn package` brings new rules, `git -C profiles pull` new profiles. The launcher finds the jar in `target/`, uses `$JAVA_HOME/bin/java` when set, and passes `$JAVA_OPTS` to the JVM.

### Anonymise

One Datadog export, then a whole directory (rotated logs included):

```bash
anonymize-logs -p acme extract-2026-11-04T08_37_19.998Z.csv
anonymize-logs -p acme -o node1-anonymized node1/
```

`-p acme` loads the customer profile (`profiles/acme.conf`). Without a profile, addresses, sessions, users, e-mails, UUIDs and site keys are still replaced, but the customer's brand names and domains are not: the report says so.

| You get | What | Share it? |
|---|---|---|
| `extract-….anonymized.csv`, `jahia.anonymized.log-…` | the anonymised logs | yes, after the checks below |
| `extract-….anonymized.map.csv`, `anonymize-logs.map.csv` | real value → placeholder, mode 600 | **never** |

One input gives one output next to the input's name in the current directory. Several inputs or a directory give one output per file (in `.` or `-o DIR`) and **one** mapping for all of them.

### Put the real values back

Typical case: an AI agent analysed the anonymised logs, and its answer must name the real hosts, users and addresses before it goes to the customer. It works the same on an anonymised log.

```bash
anonymize-logs -u -m 845.anonymized.map.txt ai-answer.txt
```

This writes `ai-answer.unanonymized.txt` (mode 600) in the current directory; `-o` changes it, `-o -` prints to stdout. It holds customer data again: only for **that** customer, never back to an AI tool. Placeholders written `Host-k7f3-0001` or without their `.example.invalid` ending are recognised too. Use the mapping of the same run: another one is refused, unless the text only holds addresses and UUIDs, which carry no run id. In that case check the mapping yourself.

Not restored: `<redacted>` secrets (never in the mapping) and the hash folders of user paths (`/users/00/00/00/`). An e-mail written with `%40` comes back with `@`. Hosts, e-mails, site keys, terms and UUIDs come back in lower case. `CHECK:` lines list the placeholders the mapping does not know.

### Read the report

The report on stderr says what was used and replaced, then ends with:

- `CHECK:` lines, one per thing to look at: no term listed, extras turned off, quads kept as versions, overwritten files, skipped files, input already anonymised, a personal profile hiding the shared one, a term that collides with placeholder words. No `CHECK:` line does not mean the file is clean, only that the tool saw nothing it knows to be risky.
- `NEXT:`, the manual step below.

## Before you share

The tool only replaces what it recognises ([docs/FORMATS.md](docs/FORMATS.md)). Before attaching the output:

1. **Read the `CHECK:` lines.** `no term listed` means you forgot `-p`.
2. **Grep for the customer** with the words you know, and the ones you did not think of (product names, environment names, people's names):
   ```bash
   grep -ciE "acme|acmecorp|production-acme" --exclude="*.map.*" *.anonymized.*
   ```
   `0` is the expected result for each file. The mapping is left out: it holds the real values. Otherwise add the term to the profile, run again, commit the profile.
3. **Look at a sample.** People's names in free text and form contents copied into a log are not detected. Page names in URLs stay too, unless you use `--paths`.
4. **Keep the mapping on your machine.** Never attach it, never commit it.

## Profiles

A profile lists what is specific to one customer: domains, brand names, environment names. It is a text file, `<name>.conf`:

| Folder | What |
|---|---|
| `profiles/`, clone of the private repository `Jahia/anonymize-logs-profiles` | **shared** profiles, maintained by the team: improve and commit them there, see its README |
| `~/.config/anonymize-logs/` (or `$ANONYMIZE_LOGS_HOME`) | **personal** profiles, to try a change. A personal file hides the shared one of the same name (the report warns) |

**Create one for every customer you work with**, in particular for the customers who refused AI: five minutes, and every engineer who shares their logs afterwards is covered.

Start from the sample ([examples/acme.conf](examples/acme.conf), invented values), then replace every value:

```bash
anonymize-logs --sample-config > profiles/acme.conf
```

```ini
[domains]
# host names and e-mails under these suffixes become host-NNNN / user-NNNN
acme.com

[terms]
# literal strings replaced anywhere, case-insensitive, also inside longer words
acmecorp
acme
production-acme

[without]
# extra categories to turn off; all are on by default, leave empty

[sites]
# site keys not seen under /sites/<key> or siteKey= (those are found automatically)

[keep]
# regex of addresses that must stay visible, e.g. ^10\.

[params]
# query parameters whose value becomes value-NNNN, '*' as wildcard (campaign tracking)
acme_*
utm_campaign
```

Good terms:

- the brand **and its fragments** (`acmecorp`, `acme`): logs carry `com.acmecorp.forms`, `acme-newsletter`, `ACMEJahiaCloud_…`;
- environment and installation names (`production-acme`, the path segment in `/apps/<env>/`), the LDAP provider key, Java package prefixes;
- hyphenated forms of domains (`www-acme-com` in generated names);
- at least 3 characters, no common word: a term is matched inside words.

Try a term once without editing the profile, then add it: `anonymize-logs -p acme -t newterm extract.csv`. Options `-d -t -s -w -k` are always **added** to the profile.

Lookup order, first found wins: `--config FILE`, then `-p NAME` (personal folder, then `profiles/`), then `./anonymize-logs.conf` in the current folder, then a `default` profile. `--list-profiles` shows both folders.

## What is replaced

| Category | Becomes | When |
|---|---|---|
| IPv4, IPv6 | `192.0.2.1` (RFC 5737), then `198.18.0.1`; `2001:db8::1`; `::ffff:192.0.2.1` for an IPv4-mapped address | always |
| truncated IPv4 at the end of a capture field (haproxy `,51.103.104.\|`, or `,51.103.104\|` right after another address) | `ipprefix-0001` | always |
| host names under a listed domain | `host-0001.example.invalid` | always (built-in: `jahia.com`, `cloud.jahia.com`, `datadoghq.*`) |
| site keys (`/sites/<key>`, `siteKey=`, derived names) | `site-0001` | always, found automatically |
| profile terms | `term-0001` | with a profile or `-t` |
| Authorization headers, secrets in URLs and JSON, credentials in URLs | `<redacted>` | extras `authz`, `passwords` |
| cookie values (names kept) | `cookie-0001` | extra `cookies` |
| session ids | `session-0001` | extras `sessions`, `jsessionid` |
| user accounts (render log, login forms, JCR audit, user nodes, LDAP paths, messages) | `account-0001` | extra `users` |
| personal values in URLs and JSON (`q`, `search`, `firstname`, `lastname`, `phone`, `address`, `city`, `message`…) and click ids (`fbclid`, `gclid`, `msclkid`…) | `value-0001` | extra `params` |
| hosts in `http(s)://` URLs and in host headers (`host:`, `x-forwarded-host:`, `cookieDomain=`) outside Jahia, its dependencies and the standards they use | `host-0001.example.invalid` | extra `urlhosts` |
| query parameters listed in `[params]` (`acme_*`), or all of them with `--all-params` (names kept, the value runs up to the next `&`, a `#` included) | `value-0001` | profile / option |
| every e-mail | `user-0001@example.invalid` | extra `emails` |
| UUIDs (JCR ids, jExperience profiles) | `00000000-0000-4000-8000-000000000001` | extra `uuids` |

**Run id.** Names carry the id of the run, left out of this table: `host-k7f3-0001.example.invalid`, `account-k7f3-0001`. A placeholder cannot be mistaken for a real name, and `-u` refuses the mapping of another run. Addresses and UUIDs must stay valid, so they carry no id. The id is random; with `-j 1` it depends only on the input and the options.

Every format with a real before/after example: **[docs/FORMATS.md](docs/FORMATS.md)**.

**Page and file names** stay by default: which page fails is usually the answer. With `--paths`, under `/sites/<key>/`, in render URLs without it (`/cms/render/live/fr/…`, the site being resolved by the server name), and in request paths of error dumps (`URL: /…`, `resource: /…`) HTTP request lines (`GET /de/… HTTP/1.1`, vanity URLs included) and full URLs whose host is not public (referers), each content segment becomes a stable `seg-NNNN`, keeping the structure, Jahia folders (`home`, `files`, `contents`…), `j:`/`jcr:` names and the file extension: `/sites/site-0001/files/seg-0003/seg-0004.pdf`.

**Extras are on by default.** Forgetting to ask for a session id or a visitor's e-mail must not leak it. Turn one off only when you need the value and know where the file goes: `-w uuids` or a `[without]` section; the report then shows a `CHECK:` line.

The hosts kept visible in URLs are listed in [src/main/resources/public-hosts.txt](src/main/resources/public-hosts.txt), built from the URLs in the Jahia code and the domains of its dependencies. Shared hosting domains (`amazonaws.com`, `github.io`, `atlassian.net`…) are never listed: a customer can own a subdomain there.

Kept on purpose: browser versions in User-Agent headers (`Chrome/99.0.100.51`), HTTP quality values (`;q=0.9`), Jahia versions ([list](src/main/resources/jahia-versions.txt), plus artifact names such as `jahia-impl-8.2.2.3.jar`), built-in accounts (`guest`, `root`, `system`, `anonymous`, `null`), built-in sites (`systemsite`, `templates`, `all`), Java package names and object references (`JahiaUserImpl@e7b199f8`). A real address equal to a listed version (for example `8.1.1.1`) stays visible; the report counts them.

Placeholder addresses come from ranges that are never routed: the 762 documentation addresses of RFC 5737, then `198.18.0.0/15` (RFC 2544), then `<ip-NNNN>` tokens. Private ranges are never used, so a placeholder cannot be mistaken for a real internal address of the cluster.

## Inputs

**Datadog Log Explorer** → Export → Download as CSV gives `extract-<timestamp>.csv` (`Date,Host,Service,Content`). An export stops at 50,000 rows and drops the **oldest** lines: if `wc -l` says 50,001, narrow the time range and export again.

Also accepted: plain log files (`jahia.log`, rotated `jahia.log-20260828…`), gzip files (detected by content), UTF-16 files re-saved by Excel, and `-` for stdin (output to stdout, no mapping unless `-m FILE`). A binary file is refused (more than 1 % NUL bytes).

**Several files or a directory**: one output per input, placeholders shared across files (the same user keeps the same `account-NNNN` from one day or node to the next), one mapping `anonymize-logs.map.csv`. Outputs of a previous run are skipped, so the same command can be run again. Two inputs with the same name (`node1/jahia.log`, `node2/jahia.log`) are refused: run once per node with its own `-o DIR`. `--join` writes all inputs into one output instead.

**Large files** are streamed: memory depends on the number of distinct values, not on the file size. The second pass runs on several threads: a 153 MB export takes about 30 s on a 10-core laptop, a 4 GB one about 12 minutes. With several threads the placeholder numbers follow the workers, not the file order (one value still gets one placeholder); `-j 1` gives the same numbers on every run. For millions of distinct sessions: `JAVA_OPTS=-Xmx4g`.

## Command reference

```text
anonymize-logs [-p NAME | -c FILE] [options] FILE|DIR...
anonymize-logs -u -m MAPPING [-o FILE|DIR] [-q] FILE...

  -p, --profile NAME     profile NAME.conf (personal folder, then profiles/)
  -c, --config FILE      any configuration file
      --no-config        no profile: built-in domains only
      --list-profiles    list the profiles and exit
      --sample-config    print an example profile and exit
  -o, --out FILE|DIR     output file, - for stdout; a directory with several inputs
  -m, --map-out FILE     mapping file (default: next to the output; none for stdin);
                         an existing FILE is refused; with -u, the mapping to read (also --map)
  -u, --unanonymize      put the real values back, needs -m
      --no-map           do not write the mapping
  -q, --quiet            no report
  -d, --domain DOMAIN    add a domain                  } repeatable, added to the profile
  -t, --term STRING      add a term                    }
  -s, --site KEY         add a site key                }
  -w, --without NAME     turn an extra category off    }
  -k, --keep REGEX       never replace these addresses }
      --terms-file FILE  more terms, one per line
      --join             several inputs into one output
      --paths            also replace page and file names under /sites/<key>/
      --all-params       replace the value of every query parameter (names kept)
  -j, --threads N        worker threads (default: cores, max 8); -j 1 reproducible numbering
      --style token      <ip-0001> instead of documentation addresses
      --no-hosts, --no-mails, --no-sites, --no-default-domains, --version-list FILE, --no-version-list
  -h, --help
```

## For maintainers

### How it works

1. Pass 1 reads all inputs once and collects the site keys, so they are known before the first line is written.
2. Pass 2 runs every line through the rules, most structured first: e-mails → host names → addresses → site keys → extras (authz, passwords, cookies, sessions, jsessionid, users, uuids) → terms. Terms come last so that a term such as `auth` cannot hide an `Authorization:` header from its rule. Each rule is skipped on lines that cannot contain what it looks for.
3. A dotted quad is a version, not an address, when it is in the version list, in an artifact name on the line, or shaped like a Jahia version (7.x–9.x) next to a version word (`Jahia 8.2.3.2`, `8.2.2.3-SNAPSHOT`, `8.1.1.2-01-…groovy`).
4. Outputs and the mapping are written to a temp file and moved into place; a crash leaves no half file. A write error on stdout fails the run.

### When a log leaks something

1. Reproduce it as a failing test in `AuditRegressionTest` (invented values).
2. Fix the rule in `Anonymizer`; `mvn package` must stay green.
3. If it is a new format, add an example to `docs/formats-examples.tsv` and run `python3 docs/gen-formats.py`. `FormatsDocTest` fails when `docs/FORMATS.md` no longer matches the engine.
4. If the leak was a missing term, fix the profile in `profiles/` instead and commit it in the profiles repository. `mvn package` checks every profile of the `profiles/` clone (skipped when there is none).
5. Add the feature to `CHANGELOG.md` under `Unreleased`.

In the docs, keep shell blocks free of trailing `# comments`: pasted into zsh they become arguments of the command (`ln … # comment` fails). Put the explanation in a sentence above the block.

### Layout

| Path | What |
|---|---|
| `src/main/java/.../Main.java` | command line, outputs, report |
| `src/main/java/.../Input.java` | streamed reading: gzip, UTF-16, line splitting, joining files |
| `src/main/java/.../Config.java` | profile lookup and parsing |
| `src/main/java/.../Anonymizer.java` | rules, placeholders, statistics |
| `src/main/java/.../Deanonymizer.java` | option `-u`: mapping reader and restoration; a new placeholder shape must be added to its pattern |
| `src/main/java/.../RunId.java` | the id of the run carried by the placeholders |
| `src/main/java/.../Ip.java` | strict IPv4/IPv6 parsing and formatting, no DNS |
| `src/main/resources/public-hosts.txt` | hosts kept visible in URLs: Jahia, its dependencies, standards |
| `src/main/resources/jahia-versions.txt` | Jahia versions never taken for addresses: released ones and the numbered milestones of `Jahia/jahia-private` |
| `src/test/java/...` | `AnonymizerTest` (rules), `AuditRegressionTest` (one test per leak found), `MainTest` (end to end), `DeanonymizerTest` (option `-u`), `ConfigTest` (profiles), `FormatsDocTest` (docs) |
| `docs/` | `FORMATS.md` and the script and examples that generate it |
| `examples/acme.conf` | example profile, the output of `--sample-config`, checked by the build |
| `profiles/` | clone of `Jahia/anonymize-logs-profiles` (shared customer profiles), ignored by git |
| `anonymize-logs.sh` | launcher |

### Quality gate

SonarQube project `Jahia_anonymize-logs_7c07532d-a356-41df-b2f7-6d18e995afff` on sonarqube.jahia.com (key and URL in `pom.xml`). The token comes from your Keychain, never from the command line. Create a *User Token* in My Account > Security. For a pull request, add `-Dsonar.pullrequest.key=N -Dsonar.pullrequest.branch=BRANCH -Dsonar.pullrequest.base=main`, otherwise the analysis replaces the one of `main`.

```bash
security add-generic-password -U -a "$USER" -s sonarqube.jahia.com -w
SONAR_TOKEN="$(security find-generic-password -a "$USER" -s sonarqube.jahia.com -w)" mvn clean verify org.sonarsource.scanner.maven:sonar-maven-plugin:sonar
```
