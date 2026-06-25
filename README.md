# Mastra npm Package Compromise Scanner

A shell script to check your projects for indicators of compromise related to the **Mastra npm supply-chain attack** (June 17, 2026).

A hijacked former-contributor npm account (**`ehindero`**) was used to republish **140+ packages across the `@mastra/*` scope** (plus the unscoped `mastra`, `create-mastra`, and `mastracode`). Every malicious version added a single new dependency: the typosquat **`easy-day-js@1.11.22`**, whose `postinstall` hook (`node setup.cjs --no-warnings`) drops a multi-stage **credential stealer + RAT**. Because `easy-day-js` is never a legitimate dependency, its presence anywhere in your dependency tree is the single strongest indicator of compromise.

- Source: [Socket - Mastra npm packages compromised](https://socket.dev/blog/mastra-npm-packages-compromised)
- No CVE/GHSA was assigned for this campaign. (The only `mastra` GHSA, `GHSA-xh92-rqrq-227v` / `CVE-2025-61685`, is an **unrelated** Sept 2025 issue.)

---

## What it checks

| Check | Description |
|-------|-------------|
| **1. easy-day-js dependency** | Scans the lockfile and every `package.json` for `easy-day-js` (the malicious `dayjs` typosquat). `1.11.22` is the weaponized version; any version is flagged because it is never legitimate. |
| **2. Compromised Mastra packages** | Scans `package-lock.json` for `@mastra/*` packages (warns to verify provenance) and flags specifically-named compromised `package@version` pairs from `import.json` (e.g. `@mastra/core@1.42.1`, `mastra@1.13.1`). |
| **3. Dropper / payload files** | Searches `node_modules` for `setup.cjs` (stage-1) and `protocal.cjs` (stage-2), verifies SHA-256 against known-bad hashes, and flags any `"postinstall": "node setup.cjs"` hook. |
| **4. Host persistence artifacts** | Checks for the RAT's persistence: `NodePackages` directory, macOS LaunchAgent `com.nvm.protocal.plist`, Linux `nvmconf.service`, Windows `NvmProtocal` Run-key, and loader beacon files `.pkg_history` / `.pkg_logs`. |

## Usage

```
./scanner.sh                    Scan current directory
./scanner.sh /path/to/project   Scan a specific project
./scanner.sh --scan-dir /path   Scan ALL subdirectories inside /path
./scanner.sh --help | -h        Show usage information
```

### Scan current directory

```bash
./scanner.sh
```

### Scan a specific project

```bash
./scanner.sh /path/to/your/project
```

### Scan all repos in a directory

```bash
./scanner.sh --scan-dir /path/to/repos
```

This scans every subdirectory inside the given path and produces a summary of clean vs flagged repositories.

## Requirements

- `bash`
- `jq` (for JSON parsing)
- `grep`, `find` (standard unix tools)
- `sha256sum` or `shasum` (for payload hash verification)

## Attack timeline

| Time (UTC) | Event |
|------------|-------|
| 2026-05-29 | Loader first seen on malware sandboxes (~19 days before the campaign) |
| 2026-06-16 07:05 | `easy-day-js@1.11.21` published as a clean bait (no install hook) by `sergey2016` |
| 2026-06-17 01:01 | `easy-day-js@1.11.22` weaponized (postinstall dropper added) |
| 2026-06-17 01:12 | First compromised Mastra publish: `@mastra/schema-compat@1.2.12` |
| 2026-06-17 01:12-02:39 | 140+ `@mastra/*` packages republished with the `easy-day-js` dropper by `ehindero` |
| 2026-06-17 | Detected by Socket (~6 min after publication); public disclosure |

## Safe versions / remediation

- **`@mastra/core`:** `1.42.0` or a later GitHub-Actions-published release. Verify per-package provenance and pin to a known-good release.
- **`easy-day-js`:** remove entirely - it is never a legitimate dependency.
- Reinstall with `npm install --ignore-scripts`; adopt `npm ci --ignore-scripts` as standing CI policy.
- Rotate **all** credentials reachable from any machine where a compromised package was installed (this is an infostealer + RAT).
- Delete the persistence artifacts listed below on every affected host.

## Indicators of compromise

### Malicious dependency

| Indicator | Detail |
|-----------|--------|
| `easy-day-js@1.11.22` | Weaponized typosquat of `dayjs`; postinstall `node setup.cjs --no-warnings` (publisher `sergey2016`) |
| `easy-day-js@1.11.21` | Clean bait version (no install hook) - still remove |

### Known-bad SHA-256 hashes

| Hash | File / role |
|------|-------------|
| `b122a9873bedf145ae2a7fd024b5f309007dbb025149f4dc4ac3f7e4f32a36a4` | `setup.cjs` - stage-1 postinstall dropper |
| `c38954e85bf5433e61e7c8f4230336695624ae88b6953afabf7bf817aa91b638` | `easy-day-js@1.11.22` `package.json` |
| `221c45a790dec2a296af57969e1165a16f8f49733aeab64c0bbd768d9943badf` | `protocal.cjs` - stage-2 stealer / RAT |

### Persistence artifacts

| Indicator | Platform |
|-----------|----------|
| `NodePackages/` (`%ProgramData%`, `~/Library`, `~/.config`) | persistence directory (all) |
| Run-key value `NvmProtocal` | Windows |
| `~/Library/LaunchAgents/com.nvm.protocal.plist` | macOS |
| `~/.config/systemd/user/nvmconf.service` | Linux |
| `protocal.cjs` | dropped stage-2 payload (all) |
| `.pkg_history`, `.pkg_logs` | loader beacon files (TMPDIR / HOME) |

### C2 infrastructure (Hostwinds LLC, AS54290)

| Indicator | Type |
|-----------|------|
| `23.254.164.92:8000` | stage-1 payload download (`/update/49890878`) |
| `23.254.164.123:443` | stage-2 / RAT C2 (`/49890878`) |
| `hwsrv-1327786.hostwindsdns.com` | C2 domain |
| `hwsrv-1327785.hostwindsdns.com` | C2 domain |

## Sources

- [Socket - Mastra npm Packages Compromised](https://socket.dev/blog/mastra-npm-packages-compromised)
- [StepSecurity - Mastra npm packages compromised using easy-day-js](https://www.stepsecurity.io/blog/mastra-npm-packages-compromised-using-easy-day-js)
- [Snyk - A forgotten contributor account compromised the entire Mastra npm scope](https://snyk.io/blog/a-forgotten-contributor-account-compromised-the-entire-mastra-npm-package-scope/)
- [Microsoft Security - Postinstall payload inside the Mastra npm supply-chain compromise](https://www.microsoft.com/en-us/security/blog/)
- [The Hacker News - Mastra npm packages compromised](https://thehackernews.com/2026/06/144-mastra-npm-packages-compromised-via.html)
