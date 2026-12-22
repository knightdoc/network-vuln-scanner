"""Close-the-loop guidance: why it matters, how to fix it, how to verify.

Every finding is enriched with plain-English impact, concrete fix steps
(platform-aware where the platform can be detected), effort/downtime hints,
and a verification instruction. The ``netscan recheck`` command then proves
whether the fix worked.
"""

from .models import Finding

# id -> (why_it_matters, [fix steps], effort, downtime_risk)
_GUIDANCE: dict[str, tuple[str, list[str], str, str]] = {
    "SMB-001": (
        "SMBv1 is an obsolete protocol with no modern protections; it was the "
        "vector for WannaCry/EternalBlue-style wormable attacks.",
        [
            "Windows: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol",
            "Windows Server GPO: set 'Enable insecure guest logons' disabled and remove SMBv1 via Server Manager > Remove Roles and Features.",
            "Linux/Samba: set 'server min protocol = SMB2' in smb.conf and restart smbd.",
            "Confirm no legacy device (old printer/scanner) still requires SMBv1 before disabling everywhere.",
        ],
        "Low (minutes per host; GPO for fleets)", "Low — modern clients use SMB2+",
    ),
    "SMB-002": (
        "Without required signing, an attacker on the network can relay captured "
        "authentication to this server and impersonate users.",
        [
            "Windows GPO: Computer Configuration > Windows Settings > Security Settings > Local Policies > Security Options > 'Microsoft network server: Digitally sign communications (always)' = Enabled.",
            "Linux/Samba: set 'server signing = required' in smb.conf and restart smbd.",
            "Roll out to clients too ('Microsoft network client: Digitally sign communications (always)').",
        ],
        "Low–medium (test with legacy devices)", "Low",
    ),
    "HTTP-001": (
        "Missing browser security headers make clickjacking, MIME-sniffing, and "
        "content-injection attacks easier against visitors.",
        [
            "nginx: add_header X-Content-Type-Options nosniff; add_header X-Frame-Options SAMEORIGIN; add_header Content-Security-Policy \"default-src 'self'\";",
            "Apache: Header always set X-Content-Type-Options nosniff / X-Frame-Options SAMEORIGIN (mod_headers).",
            "IIS: add the headers under <system.webServer><httpProtocol><customHeaders> in web.config.",
            "Over HTTPS also add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
        ],
        "Low", "None (reload web server)",
    ),
    "HTTP-002": (
        "Directory listing exposes file names and structure to anyone, often "
        "leaking backups, configs, or documents never meant to be public.",
        [
            "nginx: set 'autoindex off;' in the server/location block.",
            "Apache: 'Options -Indexes' in the directory config.",
            "IIS: disable Directory Browsing for the site.",
            "Review what was exposed; rotate any secrets that were listable.",
        ],
        "Low", "None",
    ),
    "HTTP-003": (
        "Cookies without HttpOnly can be stolen by injected scripts; without "
        "SameSite they ride along on cross-site requests (CSRF).",
        [
            "Set session cookies with HttpOnly and SameSite=Lax (or Strict).",
            "Add Secure so cookies only travel over HTTPS.",
            "In most frameworks this is one session-cookie configuration block.",
        ],
        "Low", "Low — users may need to log in again",
    ),
    "HTTP-004": (
        "Version banners help attackers pick known exploits for your exact "
        "server build. Low risk alone, free to fix.",
        [
            "nginx: 'server_tokens off;'",
            "Apache: 'ServerTokens Prod' and 'ServerSignature Off'.",
            "IIS: remove the Server header via URL Rewrite outbound rules.",
        ],
        "Low", "None",
    ),
    "TLS-001": (
        "An expired certificate breaks client trust, causes outages and "
        "warnings users learn to click through — training them for phishing.",
        [
            "Renew the certificate now (ACME/Let's Encrypt or your internal CA).",
            "Automate renewal and alert at 30/14/7 days before expiry.",
            "Reload the service and confirm the new expiry date in a recheck.",
        ],
        "Low", "Seconds (service reload)",
    ),
    "TLS-002": (
        "Self-signed certificates cannot be verified by clients, so users get "
        "warnings and real man-in-the-middle attacks look identical.",
        [
            "Issue a certificate from a trusted CA or your internal PKI.",
            "Distribute the internal CA root to managed clients via GPO/MDM.",
        ],
        "Medium (PKI rollout)", "Low",
    ),
    "TLS-003": (
        "TLS 1.0/1.1 and SSLv3 have known weaknesses and fail modern "
        "compliance baselines (PCI DSS, NIST).",
        [
            "nginx: 'ssl_protocols TLSv1.2 TLSv1.3;'",
            "Apache: 'SSLProtocol -all +TLSv1.2 +TLSv1.3'",
            "Windows/SChannel: disable TLS 1.0/1.1 via registry or IISCrypto baseline.",
        ],
        "Low", "Low — very old clients may break",
    ),
    "TLS-005": (
        "Weak ciphers (RC4, DES/3DES, NULL, EXPORT) can be broken or "
        "downgraded, undermining the encryption entirely.",
        [
            "Offer only ECDHE+AESGCM/CHACHA20 suites for TLS 1.2; TLS 1.3 suites are safe by design.",
            "Test the new cipher list against your oldest supported client.",
        ],
        "Low", "Low",
    ),
    "TLS-006": (
        "Hostname mismatch means clients cannot confirm they reached the right "
        "server; warnings erode trust and hide real attacks.",
        [
            "Reissue the certificate with SANs for every hostname clients use.",
            "Or point clients at a hostname the certificate already covers.",
        ],
        "Low", "Seconds (service reload)",
    ),
    "DNS-001": (
        "Without SPF, anyone can send mail that appears to come from your "
        "domain, enabling phishing against your customers and staff.",
        [
            "List every legitimate sender (mail provider, CRM, ticketing).",
            "Publish a TXT record like: v=spf1 include:_spf.yourprovider.example -all",
            "Keep the record under 10 DNS lookups.",
        ],
        "Low–medium (sender inventory)", "None (DNS only)",
    ),
    "DNS-003": (
        "Without DMARC, forged mail that fails SPF/DKIM can still be delivered; "
        "you also get no visibility into who is spoofing you.",
        [
            "Publish _dmarc TXT: v=DMARC1; p=none; rua=mailto:dmarc@yourdomain.example",
            "Review aggregate reports for 2–4 weeks, fix legitimate senders.",
            "Move to p=quarantine, then p=reject.",
        ],
        "Low to start; weeks to enforce", "None if staged",
    ),
    "DNS-006": (
        "Open resolvers are abused for DNS amplification DDoS and can poison "
        "or leak your users' lookups.",
        [
            "Restrict recursion to internal client subnets (BIND: allow-recursion { internal; };).",
            "If this host should not be a DNS server at all, close UDP/TCP 53.",
        ],
        "Low", "Low — confirm no external clients depend on it",
    ),
}

_DEFAULT_WHY = (
    "Exposed or misconfigured services expand the attack surface: each one is "
    "a door an attacker can probe, fingerprint, and potentially exploit."
)


def enrich(finding: Finding) -> Finding:
    """Attach close-the-loop guidance to a finding in place."""
    guidance = _GUIDANCE.get(finding.id)
    if guidance:
        why, steps, effort, downtime = guidance
        finding.why_it_matters = why
        finding.fix_steps = steps
        finding.effort = effort
        finding.downtime_risk = downtime
    else:
        finding.why_it_matters = _DEFAULT_WHY
        finding.fix_steps = [finding.remediation]
        finding.effort = "Varies"
        finding.downtime_risk = "Assess before changing production"
    location = finding.host + (f":{finding.port}" if finding.port else "")
    finding.verify = (
        f"After fixing, run: netscan recheck --report <report.json> "
        f"--finding {finding.id} --host {finding.host} --authorized "
        f"— it re-tests only {location} and records proof."
    )
    return finding


def enrich_all(findings: list[Finding]) -> list[Finding]:
    for finding in findings:
        enrich(finding)
    return findings
