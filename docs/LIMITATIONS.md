# Limitations

## What this tool is not

- **It does not certify PCI DSS compliance.** It checks a fixed set of
  configuration controls and reports gaps against PCI DSS v4.0 requirements
  and CIS-style controls. A formal assessment still requires a Qualified
  Security Assessor.
- **It is not a vulnerability scanner.** It does not probe for CVEs,
  malware, or misconfigurations outside the 15 checks listed in the README.

## Known limitations found during testing

1. **Live sysctl check is file-based only.** It reads `/etc/sysctl.conf`.
   A value applied at runtime (for example via `sysctl -w` or a drop-in
   under `/etc/sysctl.d/`) but absent from `/etc/sysctl.conf` is reported
   as "not set". On the test VM, `/etc/sysctl.conf` exists but contains
   none of the 9 expected keys, so all 9 SYS-01 sub-checks failed on the
   live run even though the kernel defaults may already be safe. Runtime
   values (`sysctl -a`) should be consulted in a future version.
2. **Live firewall check degrades to SKIP** when `ufw`/`iptables` state is
   not readable by the invoking user. On the test VM, `ufw` is not
   installed and `iptables -S` is not permitted, so FW-01 was SKIP on the
   live run.
3. **Missing files are SKIP, not PASS.** A host without OpenSSH has no
   `sshd_config`, so SSH-01 is SKIP on the live run. SKIP means "could not
   evaluate", not "compliant".
4. **Auth-log analysis reads the whole log file.** There is no time window
   or rotation handling; on a production host this should be scoped to a
   recent window.
5. **Live listening-service check depends on `ss`.** If `ss` is absent,
   SVC-01 is SKIP. On the test VM `ss -tln` returned no listening TCP
   services, so SVC-01 passed with "ports: none".
6. **Brute-force threshold is fixed at 10 failed logins per source IP**
   for the whole log window. It is a lab heuristic, not a tuned detection
   threshold.
7. **Fixture auth logs are synthetic.** The misconfigured fixture's
   47-failure brute-force pattern and the following successful root login
   are fabricated for testing; the source IP `203.0.113.45` is a
   TEST-NET-3 documentation address.

## Production considerations

- Run the auditor as a non-privileged user and accept SKIP results for
  files that user cannot read, or run it with the minimum privilege needed
  to read the target config files.
- Do not point the auditor at real credential stores; it never needs them.
- Scope the auth-log check to a time window and handle log rotation before
  using it on a production host.
- Treat every finding as a starting point for investigation, not as proof
  of compromise — AUTH-02 (successful login after brute force) is the one
  finding that warrants immediate incident-response review.
