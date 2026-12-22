# Safety and Authorized Use

This tool is for defensive testing of networks you own or are explicitly authorized to assess.

## Rules
1. **Authorization first.** Only scan targets you own or have explicit written permission to test. The tool requires an explicit scope file for this reason.
2. **Safe checks only.** No exploitation, no credential brute-forcing, no denial-of-service traffic. Checks observe; they do not attack.
3. **Mind fragile devices.** Use rate limits and gentle mode around printers, IoT, and OT equipment, which can behave badly under scanning.
4. **Handle results responsibly.** Scan reports reveal weaknesses. Store and share them like sensitive security data.
5. **Credentials stay secret.** Authenticated checks (later versions) must load credentials from a secret store, never from code, config in git, or logs.

## Lab testing
Develop and test in an isolated home lab. Intentionally vulnerable targets (DVWA, OWASP Juice Shop, Metasploitable) belong on a segmented lab network with no route to production systems or the internet unless deliberately configured.
