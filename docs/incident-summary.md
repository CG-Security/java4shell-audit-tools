# Incident Summary: Java4Shell

## Overview

Java4Shell is the name given to CVE-2026-114938, a memory corruption vulnerability in the Java runtime. It can allow remote code execution without authentication. Oracle rates it 8.1 under CVSS v3.1.

The flaw is in Java itself, not in one application. Any service that decodes Base64 from untrusted input may be exposed. Base64 is common in login tokens and HTTP headers, so the vulnerable code can often be reached before a user signs in.

The bug was reported by Calif. Oracle and OpenJDK released fixes on November 17, 2026.

**Exploitation status (checked December 28, 2026):** GreyNoise and others reported exploitation attempts from November 2026. No confirmed successful compromise was found in public reporting. The CVE was not in version 2026.12.23 of CISA's Known Exploited Vulnerabilities catalog, although CISA issued an alert urging immediate patching. This can change, so check the current status.

---

## How It Works

Java replaces its normal Base64 decoder with a faster version on CPUs that support AVX-512 VBMI. The fast version did not handle a very short leftover piece of padded input correctly, and could write past the end of the output buffer. The fix sends that leftover piece back to the normal decoder.

All of these must be true for a host to be exposed:

| Condition | Detail |
|---|---|
| Affected runtime | A HotSpot-based Java version listed below |
| x86-64 CPU with AVX-512 VBMI | Reported as Intel Ice Lake and newer, and AMD Zen 4 and newer. ARM is not affected |
| Untrusted Base64 input | The application decodes Base64 supplied by an attacker |

Oracle rates the attack complexity as high, and an exploit is reported to need adapting to each application.

Do not rely on the CPU alone. Virtual machines and containers can move to different hardware.

---

## Affected and Fixed Versions

| Java version | Affected | Fixed in |
|---|---|---|
| 27 | Before 27.0.1.1 | 27.0.1.1 |
| 25 | Before 25.0.5.1 | 25.0.5.1 |
| 21 | Before 21.0.13.1 | 21.0.13.1 |
| 17 | 17.0.6 to 17.0.21 | 17.0.21.1 |
| 18, 19, 20, 22, 23, 24, 26 | All releases | No fix |
| 8 Enterprise Performance Pack | Before 8u513-perf | 8u513-perf |
| Oracle GraalVM for JDK 17 and 21 | Before the fixed Java version | 17.0.21.1, 21.0.13.1 |
| Oracle GraalVM Enterprise 21.3 | Before 21.3.20.1 | 21.3.20.1 |

**Not affected:** standard Java 8, Java 11, Java 16, and Java 17.0.0 to 17.0.5. These do not contain the vulnerable code, but the old ones are missing other security fixes.

**IBM Semeru (OpenJ9):** its maintainers state that it is not affected, because it does not use HotSpot. Semeru uses its own release numbers, such as 17.0.21.10, so its download version should not be compared with the table above.

**Similar version numbers:** 17.0.21.0.3, 21.0.13.0.3, 25.0.5.0.3 and 27.0.1.0.3 look newer than the October 2026 releases but are still vulnerable.

---

## Indicators

No file hashes, domains or webshell names were found in public reporting. These behaviors are the best available signals.

| Indicator | Where | Notes |
|---|---|---|
| Memory crash with `StubRoutines::implDecode` | `hs_err_pid*.log`, Java 17 and 21 | Strongest signal. Can also be caused by accidental bad input |
| Memory crash with `StubRoutines::base64_decodeBlock` | `hs_err_pid*.log`, Java 25 and later | Same routine under a newer name |
| Memory crash with `java.util.Base64$Decoder` on the stack | `hs_err_pid*.log` | Look only at the crashing thread |
| Memory crash in garbage collection | `hs_err_pid*.log` | Damage is often noticed later, so Base64 is not mentioned |
| Bursts of `IllegalArgumentException` from `java.util.Base64` | Application logs | Also caused by scanners and broken clients |
| Java starting a shell, script host or download tool | EDR, Security event 4688, Sysmon event 1 | Normal for build servers. Compare with a baseline |

On Windows, a memory crash appears as `EXCEPTION_ACCESS_VIOLATION (0xc0000005)`. On Linux it appears as `SIGSEGV`.

The IOC scan only sees processes running at that moment. Use EDR or process creation logs to look back in time.

---

## Remediation

1. Update every affected Java runtime, starting with internet-facing services. Applications that bundle their own Java need an update from their vendor.
2. Restart every Java application so the new version is loaded.
3. If you cannot update immediately, use the workaround below.
4. Run the IOC scan and review logs from November 17, 2026 onward, even on patched hosts.
5. If compromise is suspected, isolate the host, keep crash logs and memory dumps, rebuild from a known good source, and rotate every credential the application could read.

### Temporary Workaround

Add this option to the Java command line and restart the application:

```text
-XX:-UseBASE64Intrinsics
```

It makes Java use its normal Base64 decoder, which may be slower. Security vendors recommend it, but check with your application vendor and test it first.

- **Do not set it for the whole machine if Java 8 is installed.** Standard Java 8 does not recognize the option and will not start.
- Setting `JAVA_TOOL_OPTIONS` replaces its current value. Add the option to what is already there.
- Some products ignore `JAVA_TOOL_OPTIONS` and have their own settings file for Java options.

---

## References

Affected versions, CPU requirements and routine names were checked against the OpenJDK source code. Other details come from the vendor and security reports below and have not been independently verified.

- [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-114938)
- [Oracle Critical Security Patch Update, November 2026](https://www.oracle.com/security-alerts/cspunov2026.html)
- [OpenJDK 21.0.13.1 source](https://github.com/openjdk/jdk21u/tree/jdk-21.0.13.1-ga)
- [CISA alert](https://www.cisa.gov/news-events/alerts/2026/11/17/critical-java-vulnerability-requires-immediate-patching)
- [Calif: original research](https://calif.io/java4shell)
- [Cyderes: Java4Shell on Windows](https://www.cyderes.com/howler-cell/java4shell)
- [Tenable FAQ](https://www.tenable.com/blog/java4shell-cve-2026-114938-frequently-asked-questions-about-openjdk-rce-vulnerability)
- [OpenJ9 statement](https://github.com/eclipse-openj9/openj9/issues/25216)
- [Oracle 8u513-perf release notes](https://www.oracle.com/java/technologies/javase/8u513-perf-relnotes.html)
