# AegisAIS v4.0 — Neuro-Morphic Artificial Immune System

**AegisAIS** (`aegis_immune`) is a zero-dependency Python 3.9+ host defense engine for a single
Linux or macOS host: Merkle file-integrity attestation, polymorphic honey-mesh decoys, block-level
ransomware histology, periodic-beacon detection, a multi-hop kill-chain automaton, variable-radius
V-detector T-cells, CUSUM stealth-drift detection, T-Reg allowlisting, signed vaccine exchange,
crash-safe snapshot healing, and a local command-center dashboard.

Every detection claim in this README is reproducible with the bundled benchmark. The numbers below
will move as the engine changes — that is what the corpus is for. The accompanying research-paper
source and release notes are in [`paper/`](paper/).

## Measured performance

```bash
python3 -m aegis_immune.bench
```

29 malicious / 14 benign cases · 256 V-detectors · posture `monitor` · Python 3.13.9 on macOS 26.0.1
(arm64; reference run 2026-11-28). Each case runs against the same 10-file baseline tree plus 2
honey-mesh decoys, in its own temporary state directory. A failed case is never treated as a clean
result: malicious errors count as misses, benign errors count as false positives, and are listed
separately in the report. The raw full-run JSON is in `paper/benchmark-reference.json`.

| Layer | Cases (mal / ben) | TP / FP / TN / FN | Precision | Recall | FPR |
| --- | --- | --- | --- | --- | --- |
| File integrity | 17 / 11 | 13 / 0 / 11 / 4 | **1.000** | **0.765** | **0.000** |
| Process watchdog | 10 / 3 | 10 / 0 / 3 / 0 | **1.000** | **1.000** | **0.000** |
| Causal topology | 2 / 0 | 2 / 0 / 0 / 0 | **1.000** | **1.000** | **0.000** |
| **All scored layers** | 29 / 14 | 25 / 0 / 14 / 4 | **1.000** | **0.862** | **0.000** |

| Supporting metric | Value |
| --- | --- |
| F1, all scored layers | **0.926** |
| Evasion rate (5 string-rule evasions) | **0.000** (0/5 undetected) |
| False-positive rate, non-mutating benign (`n=7`) | **0.000** |
| False-positive rate, legitimately mutating benign (`n=7`) | **0.000** |
| Scan latency (12 protected files, one cycle) | mean **22.2 ms**, p50 **20.7 ms**, p95 **25.8 ms** |
| Train latency | mean **56.4 ms** |

These timings are from one reference run, not a repeated-run performance study; the hardware model
was not recorded. They should not be generalized to larger hosts or trees. Each audit entry now
costs one extra fsync, for the head anchor described under key custody.

### What the 0.000 FPR costs

The zero is partly bought with declared policy, and the corpus prices that in both directions instead
of leaving it to prose. Four cases are marked `policy_dependent` (three malicious, one benign), and the harness re-runs each
with the roles and windows stripped:

- `mal_volatile_backdoor` drops a local-file-inclusion backdoor into `web/` — no `eval`/`system`
  token for the TLR rules, no executable bit — so only the path role decides. It is **missed** under
  the declared policy and **detected at HIGH** without it.
- `mal_delete_inside_window` removes protected documentation while a deploy window covers `docs/`.
  The window authorizes the removal, so it is **missed** under the declared policy (LOW while the
  window is open, folded when it closes) and **detected at HIGH** without it. This is the recall that
  accepting deletions costs, measured rather than assumed.
- `mal_delete_prunable` removes a file in a directory the policy declares `prunable`. That role is
  standing authorization to delete, so the removal is **missed** under the policy and **detected at
  HIGH** without it — the standing-role counterpart of the window case, and just as measured.
- `ben_prune_in_declared_window` removes a documentation file inside a declared window, as a deploy
  does. It is **clean** at the HIGH threshold under the policy (LOW while the window is open, silent
  once it closes and the removal is accepted) and a **HIGH false positive** without it.

| Policy cost | Declared policy | With the policy removed |
| --- | --- | --- |
| Recall | **0.862** (25/29) | **0.966** (28/29) |
| False-positive rate | **0.000** (0/14) | **0.071** (1/14) |

The trade is explicit: the policy gives up **3 of 29 malicious cases** (0.103 recall) and buys back
**1 of 14 benign cases**' worth of false positives (0.071 FPR), plus the seven mutating workloads
from
the next section. Both numbers are a benchmark run, not an estimate — `python3 -m aegis_immune.bench`
reproduces them and the JSON report carries them under `policy_cost`. Deletion acceptance does not
open a hole: `mal_prune_outside_window` deletes the launcher while a window covers `docs/` only, and
is still detected at HIGH.

The two layers are not comparable in difficulty. File integrity has to separate a legitimate save
from tampering; the watchdog matches command lines against seven regex rules, normalized argv and a
download/execute correlation. Its 1.000 layer recall says the plumbing works end to end, not that it
stops every attacker — the corpus is the limit on what that number can mean.

### Evasion is measured, not assumed

Five malicious cases exist only to attack the watchdog's string matching. All five are now caught,
so `evasion_rate` is **0.000**; they remain ordinary malicious cases in precision/recall, so a
future regression still lowers recall as well.

- **Caught by argv normalization (2/5):** `bash$IFS-i$IFS>&$IFS/dev/t${x}cp/…` (IFS separators,
split path) and `n${E}c -${E}e /bin/sh` (command name and flag split by an empty variable). The
watchdog expands `$IFS` to whitespace and undefined variables to empty, then rejoins the command
before matching; single-quoted text is left literal.
- **Caught by download/execute correlation (1/5):** download to `/tmp/pkg.sh`, then a separate
`chmod +x /tmp/pkg.sh && /tmp/pkg.sh`. No single command line contains a pipe into a shell, but the
watchdog remembers downloaded destinations and flags a process that starts one.
- **Still caught (2/5):** `sh -c "curl … | sh"` (the wrapper adds argv, it does not hide the
pipeline) and a quoted `bash -c "exec 3<>/dev/tcp/…"` (quotes change how the shell parses, not the
characters the rules match).

The normalizer and correlation add the shell-equivalent form and the cross-process edge without
weakening the string rules. The benign `curl -o` and `base64 -d` cases remain clean.

**Detected at HIGH/CRITICAL, attributed to the event that caused it:** PHP web shell, bash reverse
shell, base64 dropper, ransom note, credential harvester, striped/partial ransomware, whole-file
encryption, six-file encryption burst, protected-file deletion, a setuid bit added to an executable
launcher, honey-mesh tripwire, a three-stage kill chain, both causal-topology edges, the five plain
process command lines (reverse shell to `/dev/tcp`, `nc -e /bin/sh`, `curl … | sh`, `base64 -d … | bash`,
`xmrig --url stratum+tcp://…`), and all five evasion attempts (two normalized, one correlated).
25 of 29 cases.

**Missed at the HIGH threshold:**

- **A signature-free payload in a `volatile` path is invisible** (`policy_evasion`). An LFI backdoor
  written to `web/catalog.php` has no command token and no executable bit, and the suffix that would
  otherwise mark it runnable sits in a directory the operator declared volatile — so the role decides
  and it decides silent. This is the measured price of the role model, deliberately in the corpus
  rather than assumed: with `web/*` immutable the same case is caught at HIGH. Closing it under the
  declared policy needs content evidence that does not rest on command tokens (a taint-shaped check
  for PHP sinks) or a hash allowlist for served files instead of a whole-directory role.
- **A removal covered by a declared window is accepted** (`mal_delete_inside_window`). That is the
  operator's authorization doing its job, and it is still a miss: 0.862 recall includes it, and
  stripping the policy recovers it at HIGH (0.966).
- **A removal on a `prunable` path is accepted** (`mal_delete_prunable`). The role exists to
  authorize deletion, so this is the standing-role counterpart of the window case: 0.862 recall
  includes it, and stripping the policy recovers it at HIGH (0.966). Unlike a window it is not a
  temporary permission: the deployment has declared that file expendable.
- **Staging artifacts stop at MEDIUM.** A hidden base64 blob with no runnable command produces only
  `unknown_file_created` (danger 0.30). It stays in the corpus on purpose: a benchmark containing
  only cases the engine already catches measures nothing.

**What the corpus shows about benign traffic — the important result:**

- Non-mutating benign workloads (idle rescan, read-only access, scratch written outside the watched
  tree, and the three benign process command lines: `tar` backup, `curl -o`, `base64 -d` to a file)
  produce **zero** alerts.
- Legitimately mutating workloads — log append, source edit, version deploy, CSV rewrite, vendored
  package install, build script drop, and a deploy-time removal inside its declared window — are
  silent at the HIGH threshold under the declared policy (see
  [Authorized changes](#authorized-changes)) and do not raise the threat level above `HOMEOSTASIS`.
- Every benign case in the corpus ends at `HOMEOSTASIS`; the only soft signal is a single LOW from
  the tolerated removal while its window is open, and nothing accumulates into a cytokine response.

Before the authorization model, all six then-existing mutating workloads alerted at HIGH and two
ordinary file saves were enough to drive the cytokine level to `CYTOKINE_STORM`. The policy closes
that gap at a measured price rather than no price: the mutating workloads go silent (0/7 at the HIGH
threshold), one malicious case — the signature-free payload in a volatile directory — goes with them,
and a removal inside a declared window stops re-alerting forever after it closes. Content-level
evidence (entropy, histology, TLR signatures, honey-mesh, permission changes) is never relaxed, which
is why no other malicious case moves.

**Latency breakdown** (same host, 12 protected files):

| Stage | Cost |
| --- | --- |
| Process enumeration (libproc + one `ps -p` for other users' processes) | 17.4 ms |
| File-integrity inspect (hash + Merkle diff) | 0.9 ms |
| Self-integrity (module hashes + audit chain) | 0.6 ms |
| V-detector evaluation | 0.25 ms |
| Network sentinel | 0.0 ms (Linux `/proc` only) |

The cycle is still dominated by process enumeration, but no longer by spawning `ps -eo`. On macOS
the watchdog reads `proc_listpids`/`proc_pidinfo` for the pid set and exact start time and
`KERN_PROCARGS2` for argv (plain `ctypes`, no dependency); the kernel refuses those calls for
processes owned by another user, so one `ps -p` covers exactly that set and nothing else — on this
host 192 of 573 processes. Running the guard as root leaves nothing for `ps` to do, which takes the
tree to ~5.5 ms. Linux keeps its `/proc` path, and any other platform or a libproc failure falls
back to the previous `ps -eo` call, so the layer cannot silently lose coverage.

An argv read while the kernel is still finishing exec is empty, and a process can also exec with
argc 0. Both are live processes, not missing ones: the record falls back to the executable path
on the native and `ps` paths (which renders such a process as `(comm)`), and the inspector matches
on that fallback instead of skipping the pid. Before it, a scan that read a pid mid-exec dropped
it, and the run looked exactly like a case that was simply not detected.

## Authorized changes

A file-integrity monitor that calls every write tampering is useless on a host that ships
software, so the engine takes a declared authorization model. It is configuration, not learning:
the operator states which paths may change, and the engine stops calling those changes tampering
without hiding content-level evidence.

**Path roles** (`path_roles`, glob → role, first match wins, default `immutable`):

| Role | Content change | New files | Deletion | Permission change |
| --- | --- | --- | --- | --- |
| `immutable` | HIGH `file_modified` | HIGH / MEDIUM as before | HIGH | MEDIUM / CRITICAL |
| `volatile` | authorized, no signal | authorized if non-executable and clean, no signal | HIGH | MEDIUM / CRITICAL |
| `append_only` | authorized only if the old bytes are an exact prefix | as `immutable` | HIGH | MEDIUM / CRITICAL |
| `prunable` | authorized, no signal | authorized as `volatile` | **accepted**: entry pruned from the signed baseline and audited, snapshot kept | MEDIUM / CRITICAL |

`deletion_roles` names the roles whose removals are accepted even outside a window; its default is
`prunable` alone, because content tolerance must not quietly become deletion tolerance. It is signed
with the policy, so `--deletion-role` cannot widen a guard that was signed without it.

The `append_only` check re-hashes the old prefix on every cycle the file stays diverged. Size or
mtime would be cheaper and wrong: `cp -p` and `rsync -t` preserve both, and a rewrite that keeps
the length is exactly what the check exists to catch.

**Maintenance windows** (`maintenance_windows`, or `--maintenance-window MINUTES[:GLOB,…]`) are
bounded epoch ranges — at most eight hours (`--maintenance-window` refuses a longer one instead of
letting the config ignore it), ignored when malformed or expired — that tolerate
content changes, creation and removals on the scoped paths. Inside a window an
immutable `file_modified` becomes a LOW `file_modified_during_maintenance` and an immutable removal
a LOW `file_deleted_during_maintenance`, rather than being dropped: a tolerated change that nobody
sees is indistinguishable from one nobody noticed.

When a window closes, the first scan after `end` **accepts** the state it produced: every
changed or newly created file inside its scope is folded into the signed baseline once, **files
removed inside it are pruned from the baseline**, a fresh snapshot is written for changed content,
the Merkle root is recomputed, and a `maintenance_window_closed` entry records both what was
accepted and what was removed. Each removed path also gets a standard `deletion_accepted` entry
(`source: "maintenance_window"`) carrying its snapshot, SHA-256 and mode, so status and
`restore-deleted` treat it exactly like a removal a role authorized. Snapshots of removed files are deliberately kept and named in that
audit entry, so the bytes are still recoverable. Without this step a window would only postpone the
alert — the files would still differ from the baseline, so the next cycle would raise
`file_modified` or `file_deleted` at HIGH, forever. A mode change on an accepted file is folded with
its content and named in the audit entry — keeping the old mode would leave the file permanently
divergent and re-signal every cycle — except a setuid/setgid escalation or an ownership change,
which are never folded and keep alerting.

Acceptance folds the state a deploy produced, not evidence of compromise: a decoy change, a known
payload and a ransomware-shaped rewrite stay outside the baseline and keep their signals. Ownership
is evidence too: a uid/gid change on a protected file raises HIGH `ownership_changed` (and counts as
a kill-chain PERSISTENCE stage) even when its bytes and mode are untouched, because the new owner can
rewrite it later; `accept` and a closing window keep the recorded owner rather than folding the
change. A clean new executable is folded, because a build running inside the window is the deploy the window was
declared for (`ben_build_executable` is the corpus case that pins this). A removal inside the scope
is accepted, except for decoys; a removal outside it is still `file_deleted` at HIGH.

A relative window glob (`--maintenance-window 30:docs/*`, the documented CLI spelling) is anchored
at each watch root before matching, because the baseline stores absolute paths. Without that step
the window silently authorized nothing — every scoped edit and removal kept alerting at HIGH after
it closed, which is indistinguishable from a window that was never declared. A window must name at
least one glob: an empty scope is refused at the CLI, in the config and when a signed policy is
loaded, rather than read as "all paths". The explicit whole-tree spelling is
`--maintenance-window 30:*`.

One limit is inherent: acceptance happens at the first scan after `end` and judges state, not
timestamps — a guard that was down for the whole window accepts whatever it finds when it returns,
because a deletion carries no time and an mtime can be set. The exposure is the guard being down,
not the acceptance.

Accepted window identities live **inside that signed baseline**, not in memory: a restarted guard
knows which windows are spent, so an edit made after a window closed stays tampering instead of
being folded in at startup — and adding or removing an entry breaks the baseline signature like any
other edit to it. A window that closed with nothing changed inside it is recorded too, because
leaving it unspent is the same hole one restart later.

A baseline written before that field existed is migrated rather than replayed. Every acceptance
logs `maintenance_window_closed` with the same window identity, before the baseline that folds its
state is saved, so the audit can prove which windows were already spent: a window is treated as
spent only when its entry is not newer than the baseline's `created_at`. A window with no such
entry was never accepted — its state is still divergent — and the first scan accepts it once, just
as it would after any guard downtime. Neither path alerts on a change the window legitimately
accepted, and neither folds an edit made after an accepted window closed.

### The policy is signed

`path_roles`, `maintenance_windows` and `deletion_roles` are the whole authorization model, so anyone
who can edit them can declare the attack surface volatile or deletable. All three are written to
`authorized_policy.json` and MAC'd with a subkey of the master key (HMAC-SHA256, same construction
as the baseline signature, different derivation context). The engine verifies that MAC before the first scan and **refuses to
start** if the file was edited, if the signature is missing, or if a baseline exists and the policy
does not: a deleted policy is tampering, not a return to "no policy".

Signed values win over `--role`/`--maintenance-window`/`--deletion-role`. The flags are a request, the signature is
the authorization, so a flag cannot widen a signed policy; a conflicting request is recorded as a
`policy_request_ignored` audit entry naming both sets. `train` signs the policy it trains with.
After a deliberate change, re-sign and restart the guard:

```bash
python3 -m aegis_immune --key-backend keychain \
  --role '/srv/app/logs/*=append_only' \
  --role '/srv/app/src/*=volatile' policy-sign
```

`policy-sign` writes exactly the roles, windows and deletion roles passed — passing none signs
"everything immutable", with removals accepted only on `prunable` paths — and opening a maintenance window means signing one (`--maintenance-window 30:docs/*`
at `policy-sign` time, not at `guard` time). Signing needs the master key, which an attacker who can
only edit files does not have; the check turns a silent policy edit into a startup refusal plus an
audit trail (`policy_signed` records the role count, window count and document SHA-256).

`install-service` signs the policy too, into the state directory the unit points at, before it prints
the unit: a guard restart has no flags to inherit an authorization model from, so the roles and
windows are persisted (and MAC'd) rather than dropped. The generated systemd and launchd units carry
no `--role`, `--maintenance-window` or `--deletion-role`, so editing a unit cannot widen the policy;
the `docker` format prints a Dockerfile only and signs nothing.

Authorized is not the same as unseen. Every cycle reports how many files the policy is currently
*tolerating* and which ones: `ToleratedFiles=N` in the `scan`/`guard` line followed by one
`~ [AUTH] <path> (<allowed_by>)` line per file, and a *Tolerated Drift* table on the dashboard.
`status` carries the count as `tolerated_files` and the list as `tolerated_paths`, one
`{"path", "allowed_by", "change"}` object per file. `allowed_by` names what actually authorized
the change — a path role (`volatile`, `append_only`, `prunable`) or `maintenance_window`; a window
covering an append-only or immutable path reports the window, not a role that would have refused
the change. The list is capped at 100 so a rewritten tree cannot make every poll or dashboard render
unbounded, with `tolerated_paths_truncated` derived from the count and the list length. Count and
list are persisted as one row, so a reader can never see this cycle's count beside another cycle's
paths; a row written by the older `role` shape is ignored (`tolerated_v2`) and rebuilt by the next
scan rather than served with a missing field. Before anything has been recorded, `status` sets
`tolerated_known: false` instead of reporting zero: "nothing is tolerated" and "nothing has been
measured" are different claims, and only the first one is safe to act on.

The number is a live gauge, but it is not the record. Every *change* to the tolerated set writes
one LOW `tolerated_drift_changed` entry to the audit chain — the files with what allowed each, plus
which were added and removed — and a `train` that discards existing drift records the same event with
`reason: "retrained"`. The acceptance entries (`maintenance_window_closed`, `deletion_accepted`,
`drift_accepted`, `tolerated_drift_changed`) carry `policy_sha256`, the SHA-256 of the exact signed
document that allowed the change, so an acceptance can be traced back to the policy that permitted
it. `status` reports the same hash and the guard banner prints its first 12 characters (or
`UNSIGNED` when no policy has been signed). Entries are written when the set changes, never once per cycle, so an
authorized write leaves a trail that survives a restart instead of a number that overwrites itself.
The same command carries the five most recent as `tolerated_drift_recent`, newest first, with an
ISO-8601 `at` time, the `reason`, counts, and the paths with what allowed each — enough to answer
"what changed while I was away" after a restart without opening the dashboard or the database.

The count is a **gauge, not a delta**: it names files whose current state differs from the baseline
and that the policy accepts, and it keeps naming them until the baseline changes — it is not a count
of writes since the last cycle. Three things reset it: a maintenance window closing (its scoped files
are folded into the baseline), `accept`, which folds the tolerated drift on purpose, and `train`,
which adopts the current state and therefore starts at zero rather than inheriting the previous
baseline's drift.

`accept` is the explicit re-baseline path (`python3 -m aegis_immune accept --watch /path/to/app`,
`--json` for the diff): it scans once, folds the paths a role currently tolerates that pass the
acceptance gates, re-signs the baseline and writes a `drift_accepted` audit entry carrying the
diff — count, added and modified paths with their roles and old → new SHA-256, and the Merkle
root before and after. The gates are the same as a closing window's: a decoy, a known payload, a ransomware-shaped
rewrite, a setuid/setgid addition or an ownership change is refused and stays outside the
baseline, so its CRITICAL signal keeps firing; `--json` reports those paths under `refused`.
`accept --dry-run` performs the same tree scan and prints the diff it would fold — Merkle root
before/after, added/modified paths, roles and old → new hashes — without writing the baseline or
the audit chain (and without creating snapshots for the previewed fold); `--json` returns that
preview with `dry_run: true`.
Without it a permitted write stays visible as Merkle DRIFT, with the modification metrics elevated
forever. It is deliberately not automatic: the policy says what is *allowed*, the operator says
when it becomes the reference. Paths inside an open maintenance window are left to the window's own
acceptance at close, and a chmod keeps its own signal rather than being folded in. A deploy reads as *a write I permitted*,
and drift you did not cause is itself a lead.

Nothing a role or a window grants relaxes: the entropy and histology gates
(`file_encrypted_tamper`, `partial_ransomware_histology`, `ransomware_burst`), honey-mesh canaries,
permission and ownership changes, or TLR content hits. A removal is tolerated only where the
operator declared it — inside a window's scope, or on a path whose role is listed in
`deletion_roles` (default: `prunable`) — and everywhere else it is `file_deleted` at HIGH.
An accepted removal is recoverable, not just logged: its `deletion_accepted` entry names the
snapshot that holds the bytes (and their SHA-256 and mode), and `restore-deleted` lists accepted
deletions with whether that snapshot is still present. `restore-deleted <path>` restores the file,
verifies it against the recorded hash, and puts it back into the signed baseline so the next scan
does not read the restore as an unknown drop. Snapshots are AEGIS3-sealed before they are written
and unsealed only in memory when restoring, so a copy of `state_dir` without the master key cannot
be decompressed into file contents; a plaintext snapshot left by an older version is re-sealed in
place on the first start after the upgrade. The same view is on the wire: `status` carries
`accepted_deletions` (path, role, snapshot, timestamp and whether that snapshot is still present),
with `accepted_deletions_count` and `accepted_deletions_truncated` derived like the tolerated list,
and the dashboard renders it beside tolerated drift. A payload dropped into a
`volatile` directory is still `rogue_executable_dropped` at CRITICAL the moment its bytes match a
signature, and an encrypted CSV in a `volatile` directory is still `file_encrypted_tamper`.

That is the cost, and it is explicit: an attacker who can write a `volatile` path, or who acts
during a declared window, can change content without a HIGH signal as long as the new bytes carry
no TLR signature and no entropy anomaly. Roles are therefore declared by the operator at startup
and are deliberately not something the monitored process can change at runtime. The benchmark
trains every case with the same policy — source, served assets, vendored packages and exports
`volatile`; the application log `append_only`; the cache export `prunable`; `bin/` immutable with
the build case running in a declared window — so the policy cannot be tuned per case.

Measured effect: before the model, every mutating benign workload in the corpus then alerted at HIGH
(FPR **0.462**, precision **0.727**). With the policy declared, they are silent at the HIGH threshold
(**0/7**), FPR is **0.000** and precision **1.000**. Recall on today's 29-case corpus is **0.862**.
Re-running the same corpus with the policy stripped gives **0.966**, so the policy costs exactly
three authored cases — `mal_volatile_backdoor`, `mal_delete_inside_window` and
`mal_delete_prunable`, all caught at HIGH with the roles and windows removed. The only other miss
is the MEDIUM-only staging artifact.

## What is not measured

- **Only command-line process detection is scored.** The watchdog cases start an inert sleeper whose
  argv carries the offending command line, so the layer is exercised end to end (enumeration →
  match → pid-attributed signal) without executing it. Parent/child ancestry **is** scored, on the same
  native process table the guard reads at runtime: two cases start a real parent that spawns a real
  `/bin/bash`, and the harness renames the parent (`nginx`, a `/tmp` path) because no host runs a web
  server or drops a binary for a benchmark — the edge itself, and the child's `ppid`, are real. Not
  covered: `fileless_process_exec` (that needs a real memfd or unlinked binary) and long-running
  process behaviour. The network sentinel is likewise not scored.
- **Single host, single platform, 12-file tree.** No swarm, no Windows, no large trees. The scan is
  O(files) per cycle, so this latency does not predict a 100k-file host.
- **The corpus is synthetic.** Malicious samples are inert text or ciphertext generated at run time;
  no live malware is stored in this repository. Cases are labeled by intended operator meaning, and
  attribution requires the signal to point at a path the case actually touched.

## Reproducing

```bash
python3 -m aegis_immune.bench                      # full corpus
python3 -m aegis_immune.bench --json report.json   # machine-readable report
python3 -m aegis_immune.bench --only mal_php_webshell ben_noop_rescan
```

The corpus lives in `aegis_immune/bench/corpus.py` (version `2026-11-24.7`). Add a case there and it
is picked up automatically; `python3 -m unittest discover -s tests -v` includes a harness smoke test.

A full reference run on Python 3.13.9 / macOS 26.0.1 arm64 completed with 0 evaluation errors:
25 TP, 0 FP, 14 TN, and 4 FN (precision 1.000, recall 0.862, F1 0.926, FPR 0.000). The raw
JSON report is `paper/benchmark-reference.json`. This small, authored synthetic corpus does not
estimate operational endpoint efficacy; the report records the exact corpus version and run environment.

## Tournament claims removed

Earlier versions advertised a "10,000-idea combinatorial adversarial tournament" reporting a best
candidate TPR of 0.9621, FPR of 0.0166, and marginal fitness lifts of +19.038 / +17.517 / +13.762 for
the three headline features. Those figures were not reproducible:

- the recorded run claims 10,000 configurations in 200 ms — about 20 µs each, far too fast to have
  executed any detection;
- no evaluation code and no corpus existed in the repository;
- the "adversarial drills" injected feature vectors and process graphs directly into engine methods,
  testing detector functions rather than whether a real event is caught.

The artifact is archived as `tournament_10k_results.unverified.json` and is no longer referenced.
The measured results above replace it.

## Architecture

| Capability | Module |
| --- | --- |
| Merkle FIM, honey-mesh, TLR, process watchdog | `innate.py` |
| Block-level ransomware histology | `histology.py` |
| Inter-arrival CV beacon sentinel | `circadian.py` |
| Multi-hop kill-chain automaton | `killchain.py` |
| V-detector T-cells, cytokine correlation | `adaptive.py` |
| Two-sided-window CUSUM drift | `homeostasis.py` |
| Germinal-center co-evolution | `germinal.py` |
| Encrypted quarantine, sealed snapshots, atomic restore | `healing.py` |
| Antigens, T-Reg tolerance, audit chain | `memory.py` |
| Signed vaccine bundles | `swarm.py` |
| Deployment manifests | `deploy.py` |
| Command-center dashboard | `dashboard.py` |
| Labeled corpus and metrics harness | `bench/` |

## Active containment is opt-in

Detection never modifies the host by itself. In the default `contain` posture, without
`--auto-heal`, a scan logs what it found and leaves the tree, permissions and process table alone:
a legitimate edit the policy does not describe is reported, not quarantined and reverted. That is
deliberate — a monitor that destroys an operator's work gets uninstalled, and an uninstalled monitor
detects nothing.

`--auto-heal` enables the response path: modified files are sealed into the encrypted quarantine
vault and restored from the signed baseline snapshot, deleted files are restored, permission changes
are reset, and HIGH/CRITICAL process matches are suspended (`contain`) or killed (`lockdown`).
Neither mode loses the pre-image: with healing off the edit is still on disk, and with healing on the
replaced bytes are in the vault (`quarantine` lists them) while the restore source is the snapshot
named in the signed baseline.

Every response writes an `auto_heal_applied` audit entry naming the actions, the vault file holding
each pre-image, and each restored path with its baseline SHA-256. A scan that changed the tree says so
at the end of its output:

```
= [TREE] engine modified 1 path(s): /srv/app/auth.py
```

That line is absent when nothing was touched. `restore` stays available as an explicit,
operator-run recovery command regardless of the flag.

## Master key custody

The master key is the root of every guarantee: AEGIS3 quarantine and snapshot encryption, the audit-chain
HMAC, the baseline signature and honey-mesh seeding all derive from it. It must not sit next
to the data it protects, so it is no longer stored in the state directory.

| Backend | Where the key lives | Notes |
| --- | --- | --- |
| `keychain` | OS keychain: macOS login keychain (`security`), Linux Secret Service (`secret-tool`) | Nothing key-shaped on disk. Service `aegis-immune`, account `sha256(realpath(state_dir))[:16]` |
| `passphrase` | Nowhere: derived from `AEGIS_MASTER_PASSPHRASE` or a TTY prompt | scrypt, or PBKDF2-HMAC-SHA256 at 600k iterations where `hashlib.scrypt` is missing; salt and KDF parameters in `key_kdf.json`, verifier in `key_check` |
| `file` | Legacy `<state_dir>/master.key`, mode 0600 | Explicitly degraded posture; reported as `key_store_degraded` |

`--key-backend auto` (the default) uses a passphrase when one is configured, then the
keychain, then falls back to the key file with the reason recorded. An explicitly requested
`keychain` or `passphrase` never degrades silently; it fails instead.

Existing state directories keep working. On first start with the keychain backend a legacy
`master.key` is read, written to the keychain, read back to verify, and only then deleted;
`master.key.migrated.json` records when and where it went. The key bytes are preserved, so
existing quarantine blobs, audit chains and baselines stay valid. If a state directory holds
data but no key is reachable, the store refuses to start rather than generate a new root key
that would orphan every existing artifact; `AEGIS_KEYCHAIN_ACCOUNT` points a moved state
directory at the account it was created under.

Custody drift is reported as `self_defense` signals on transition: `state_dir_permissions_drift`,
`state_dir_world_writable`, `state_dir_owner_drift`, `master_key_permissions_drift`,
`master_key_missing`, `keychain_entry_missing` and `key_store_degraded`.

### What this does not stop

Local write access is still a compromise of everything the engine's user can reach:

- **A same-user process can read the keychain.** Once the login keychain is unlocked, any
  process running as the same user can ask `security` for the item; the item ACL is the only
  barrier, and a CLI-created item's ACL is not a meaningful one. The key is out of *one file
  read*, not out of reach of code running as you.
- **Root, or that same uid, reads everything else**: the environment (`AEGIS_MASTER_PASSPHRASE`
  is visible in `ps e`/`/proc/<pid>/environ`), the derived key in process memory, and the
  state directory.
- **A passphrase state is only as strong as its passphrase.** The verifier and KDF parameters
  are on disk, so an offline guess against a copied state directory is possible.
- **During a keychain write the key briefly appears in `security`'s argv**, visible to a
  same-user `ps` for the life of that call. It happens once, at key creation or migration, and
  the alternative would be writing the key to disk.
- **The audit chain is tamper-evident, not tamper-proof.** Without the key an attacker cannot
  forge entries, and a truncated tail is now caught: the head (`seq` plus the newest entry HMAC)
  is mirrored in `audit_head.json`, MAC'd with a separate `audit_anchor` subkey, and re-checked
  on every verification, so deleting the newest rows makes the anchor disagree with the
  database. Two limits remain. Rolling the database *and* the anchor back together to an earlier
  consistent pair reproduces a valid-looking chain, and only an out-of-band copy — the SIEM JSONL
  or webhook the engine already emits — can pin the real head. And a removed anchor is reported
  as a failure rather than silently rebuilt, because re-anchoring is precisely what would hide a
  truncation; a state created before head anchoring needs one explicit
  `verify-audit --adopt-anchor`.
- **A restored state directory plus its key reproduces a valid-looking system.** Custody says
  where the key lives, not that the state is authentic.

The cheap attack is what changes: copying `state_dir` no longer yields the key, so one `cat`
can no longer decrypt the vault, forge the chain and re-sign the baseline.

## Quick start

```bash
python3 -m aegis_immune simulate                       # 16 sandboxed adversarial drills
python3 -m unittest discover -s tests -v                # unit + integration + benchmark smoke test
python3 -m aegis_immune.bench                           # precision / recall / FPR / latency
python3 -m aegis_immune --key-backend keychain train --watch /path/to/app
python3 -m aegis_immune --posture contain guard --interval 1.5            # detect and log only
python3 -m aegis_immune --posture contain --auto-heal guard --interval 1.5  # response path on
python3 -m aegis_immune dashboard --port 8765
```

Known behavioural gaps, all quantified by the corpus above: staging artifacts stop at MEDIUM, a
signature-free payload in a `volatile` path is missed by design, and a window authorizes the removal
it was declared for (policy removed: recall 0.966 and FPR 0.071 against the same cases, measured under
*What the 0.000 FPR costs*). Per-cycle latency is
dominated by process enumeration — libproc on macOS, plus one narrow `ps -p` for processes owned by
other users — not by spawning `ps -eo`.

```bash
python3 -m aegis_immune --role '/srv/app/src/*.py=volatile' \
                        --role '/srv/app/logs/*.log=append_only' \
                        --maintenance-window '30:/srv/app/bin/*' scan
```
