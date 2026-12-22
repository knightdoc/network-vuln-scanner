# Differentiation Strategy: Elevating Beyond Similar Tools

Most scanners (Nmap, Nessus, OpenVAS, Nuclei) are good at *finding* things.
They are much weaker at helping a small team **understand, fix, verify, and
keep fixed** what they found — without enterprise pricing, cloud upload of
sensitive network data, or a 400-page PDF nobody reads.

## Flagship idea: the close-the-loop scanner

**Find → Explain → Fix → Recheck → Prove.**

Every finding gets:

1. **Plain-English explanation** — what it is, how an attacker would use it,
   and why it matters on *this* host.
2. **Platform-specific fix** — copy-paste config for the detected platform
   (Apache vs. nginx vs. IIS; Linux vs. Windows GPO/registry; specific
   appliance steps), plus effort and downtime-risk estimates.
3. **One-click recheck** — re-run only that check against only that host/port
   to verify the fix, in seconds.
4. **Proof of fix** — before/after evidence with timestamps, exportable for
   audits, tickets, or clients.

Competitors report findings; almost none close the loop for small teams.
This is the feature to build the product identity around.

## Ranked differentiators

### 1. Close-the-loop remediation (above)
Fix snippets per platform + targeted recheck + proof. Fits the existing
finding model (evidence + remediation already required).

### 2. Attack-path stories, not finding lists
Correlate findings into plain-English chains: "SMBv1 enabled + signing not
required + file server role = credential relay and lateral movement risk."
Show blast radius per host. Enterprise tools do graph analysis at enterprise
prices; small-team tools just list CVEs.

### 3. Drift guardian / change intelligence
A lightweight always-on mode: baseline approved devices/services, then alert
only on meaningful change — new device, new open port, service version
change, certificate expiring in 14 days, a fixed finding regressing. Noise
suppression is the product: "nothing changed" should be silent.

### 4. Fix-order by real-world risk, not raw CVSS
Prioritize with context: known-exploited (CISA KEV), exploit probability
(EPSS), internet-facing vs. internal, asset criticality tags, and fix effort.
Output is a ranked "fix these 5 first, here's why, here's the effort" list.

### 5. Safe-by-design proof
Pre-flight scope guard, dry-run estimate (hosts × ports × packets × time),
per-device fragility profiles (IoT/OT gentle mode), automatic backoff when
latency rises, kill switch, and a signed authorization/audit log of every
scan. Safety is currently a promise; make it a visible feature.

### 6. Evidence you can replay
Each finding stores the exact (redacted) request/response evidence, a hash,
and *why* confidence is confirmed vs. potential. One-click false-positive
marking that the tool learns from locally.

### 7. Local-first privacy
No cloud upload, offline CVE database updates, reports never leave the
machine unless the user exports them. A real selling point for labs, MSPs,
and privacy-conscious teams versus cloud scanners.

### 8. Visual network map + device identity
Topology view with device fingerprinting (MAC vendor, mDNS/SSDP banners,
hostname patterns) to spot shadow IT and unknown devices at a glance.

### 9. Training / lab mode
Built-in intentionally-vulnerable lab targets and guided explanations of
each finding. Nobody else serves students and home-lab learners well; it
also builds the community that later adopts the tool at work.

### 10. Policy packs and CI gates
Version-controlled scope + custom rules (YAML), CIS-style baseline packs,
and a CI mode that fails a build when a new critical finding appears.

## Positioning

- **Not** "another Nmap" (raw scanning speed/depth) and not "cheap Nessus"
  (plugin count).
- **Is:** the scanner that helps small networking/security teams fix and
  *prove* fixes, safely, locally, in plain English — Linux-first, with a
  clean app for end users.

## Suggested build order

1. v0.3 — CVE enrichment with KEV/EPSS-aware prioritization (feeds #4)
2. v0.4 — History, diffs, drift alerts (feeds #3), targeted recheck (#1)
3. v0.5 — Desktop GUI with fix snippets and proof-of-fix export (#1)
4. Later — Attack-path correlation (#2), network map (#8), lab mode (#9)
