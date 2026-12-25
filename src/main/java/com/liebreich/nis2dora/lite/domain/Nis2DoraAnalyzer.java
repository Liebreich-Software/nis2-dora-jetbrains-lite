package com.liebreich.nis2dora.lite.domain;

import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Deterministic, 100% zero-egress NIS2 (Directive (EU) 2022/2555) &amp; DORA (Regulation (EU) 2022/2554)
 * static analyzer covering 16 high-signal rules:
 * <ul>
 *   <li>NIS2-01..06: Audit logging, incident SLAs, encrypted backups/RTO, supply chain/SBOM, TLS/crypto, MFA/RBAC</li>
 *   <li>NIS2-07: RFC 9116 {@code security.txt} completeness, expiration, and HTTPS enforcement</li>
 *   <li>NIS2-08: Dependency wildcard pinning, insecure HTTP registries, and high-impact offline CVE checks</li>
 *   <li>NIS2-09: CORS wildcard + credentials, weak CSP (unsafe-eval/unsafe-inline), and disabled HSTS</li>
 *   <li>NIS2-10: Dockerfile root/ENV secret/ADD http/chmod 777 &amp; Kubernetes privileged/runAsNonRoot/hostNetwork/Secret risks</li>
 *   <li>DORA-01..06: ISO 17442 LEI Mod 97-10, Register of Information CSV, 4h/72h/30d incident SLAs, TLPT staleness, exit strategy, DR drills</li>
 * </ul>
 */
public final class Nis2DoraAnalyzer {

    public static final long MAX_FILE_BYTES = 2L * 1024L * 1024L;

    private static final Set<String> SCANNABLE_EXTS = Set.of(
            ".yml", ".yaml", ".json", ".toml", ".xml", ".csv", ".properties", ".conf", ".ini", ".cfg",
            ".env", ".md", ".txt", ".ts", ".js", ".mjs", ".cjs", ".java", ".kt", ".kts", ".py", ".go",
            ".cs", ".tf", ".hcl", ".gradle", ".nginx", ".htaccess"
    );

    private static final List<String> SKIP_SEGMENTS = List.of(
            "/node_modules/", "/.git/", "/dist/", "/build/", "/target/", "/vendor/", "/.gradle/", "/.idea/",
            "/.nis2-dora-evidence/", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "cargo.lock", "poetry.lock"
    );

    // NIS2-01..06
    private static final Pattern AUDIT_DISABLED = Pattern.compile("(?i)\\b(audit[_-]?log(?:ging)?|skip[_-]?risk[_-]?assessment|enable[_-]?audit)\\b[\"']?\\s*[:=]\\s*[\"']?(false|disabled|off|none|0)\\b");
    private static final Pattern SKIP_RISK_TRUE = Pattern.compile("(?i)\\b(skip[_-]?risk[_-]?assessment|disable[_-]?audit)\\b[\"']?\\s*[:=]\\s*[\"']?(true|yes|1)\\b");
    private static final Pattern RETENTION_DAYS = Pattern.compile("(?i)\\b(?:audit[_-]?)?retention[_-]?days\\b[\"']?\\s*[:=]\\s*[\"']?(\\d+)\\b");

    private static final Pattern INCIDENT_SLA = Pattern.compile("(?i)\\b(early[_-]?warning[_-]?hours|incident[_-]?(?:notify|notification|report(?:ing)?)[_-]?hours|sla[_-]?hours)\\b[\"']?\\s*[:=]\\s*[\"']?(\\d+)\\b");
    private static final Pattern BACKUP_DISABLED = Pattern.compile("(?i)\\b(backups?[_-]?enabled|backup|backup[_-]?encryption|dr[_-]?enabled)\\b[\"']?\\s*[:=]\\s*[\"']?(false|disabled|none|off)\\b");
    private static final Pattern RTO_RPO = Pattern.compile("(?i)\\b(rto[_-]?hours|rpo[_-]?hours)\\b[\"']?\\s*[:=]\\s*[\"']?(\\d+)\\b");

    private static final Pattern DOCKER_LATEST = Pattern.compile("(?im)^\\s*(?:FROM|image\\s*:)\\s+['\"]?([a-zA-Z0-9._\\-/:]+):latest(?:\\s|$|['\"])");
    private static final Pattern UNSIGNED_FLAG = Pattern.compile("(?i)\\b(verify[_-]?signature|sbom[_-]?required)\\b[\"']?\\s*[:=]\\s*[\"']?(false|0)\\b|\\b(allow[_-]?unsigned)\\b[\"']?\\s*[:=]\\s*[\"']?(true|1)\\b");

    private static final Pattern WEAK_TLS = Pattern.compile("(?i)\\b(TLSv1(?:\\.[01])?(?!\\.\\d)|SSLv[23]|TLS_1_0|TLS_1_1)\\b");
    private static final Pattern TLS_VERIFY_OFF = Pattern.compile("(?i)\\b(rejectUnauthorized|verify[_-]?ssl|ssl[_-]?verify|tls[_-]?verify)\\b[\"']?\\s*[:=]\\s*[\"']?(false|0)\\b|\\b(InsecureSkipVerify)\\s*[:=]\\s*(true)\\b");
    private static final Pattern WEAK_CRYPTO = Pattern.compile("(?i)\\b(algorithm|cipher|hash[_-]?alg|digest|mode)\\b[\"']?\\s*[:=]\\s*[\"']?(MD5|SHA-?1|RC4|DES|3DES|AES-\\d+-ECB)\\b");

    private static final Pattern MFA_OFF = Pattern.compile("(?i)\\b(mfa|mfa[_-]?required|enforce[_-]?mfa|two[_-]?factor|rbac|rbac[_-]?enabled)\\b[\"']?\\s*[:=]\\s*[\"']?(false|disabled|off|0)\\b");
    private static final Pattern AUTH_BYPASS = Pattern.compile("(?i)\\b(disable[_-]?auth|allow[_-]?anonymous|anonymous[_-]?access)\\b[\"']?\\s*[:=]\\s*[\"']?(true|yes|1)\\b|\\bPermitRootLogin\\s+yes\\b");

    // NIS2-07: security.txt RFC 9116
    private static final Pattern SEC_CONTACT = Pattern.compile("(?im)^\\s*Contact\\s*:\\s*(\\S+)");
    private static final Pattern SEC_EXPIRES = Pattern.compile("(?im)^\\s*Expires\\s*:\\s*(\\S+)");
    private static final Pattern SEC_CANONICAL = Pattern.compile("(?im)^\\s*Canonical\\s*:\\s*(\\S+)");

    // NIS2-08: Dependency / SBOM / CVE hygiene
    private static final Pattern PKG_WILDCARD_JSON = Pattern.compile("\"([a-zA-Z0-9@._/-]+)\"\\s*:\\s*\"(\\*|latest|>=\\s*0(?:\\.0)?(?:\\.0)?)\"");
    private static final Pattern HTTP_REGISTRY = Pattern.compile("(?i)\\b(?:registry|index-url|extra-index-url|repository|url)\\b[\"']?\\s*[:=]\\s*[\"']?(http://(?!localhost|127\\.0\\.0\\.1)[^\\s\"']+)");
    private static final Pattern CVE_LOG4J = Pattern.compile("(?i)log4j-core[\"':\\s=<>/-]*(2\\.(?:[0-9]|1[0-4])(?:\\.\\d+)?)\\b");
    private static final Pattern CVE_SPRING = Pattern.compile("(?i)spring-(?:beans|webmvc)[\"':\\s=<>/-]*(5\\.3\\.(?:[0-9]|1[0-7]))\\b");
    private static final Pattern CVE_LODASH = Pattern.compile("(?i)[\"']?lodash[\"']?\\s*[:=<>~^]+\\s*[\"']?(4\\.17\\.(?:[0-9]|1[0-9]|20)|[0-3]\\.\\d+\\.\\d+)\\b");
    private static final Pattern CVE_MINIMIST = Pattern.compile("(?i)[\"']?minimist[\"']?\\s*[:=<>~^]+\\s*[\"']?(1\\.2\\.[0-5]|0\\.\\d+\\.\\d+)\\b");
    private static final Pattern CVE_PYYAML = Pattern.compile("(?i)\\bpyyaml\\s*(?:==|<=|~=)\\s*([0-4]\\.\\d+(?:\\.\\d+)?|5\\.[0-3](?:\\.\\d+)?)\\b");
    private static final Pattern CVE_JACKSON = Pattern.compile("(?i)jackson-databind[\"':\\s=<>/-]*(2\\.(?:[0-9]|1[0-2])\\.\\d+|2\\.13\\.[0-3](?:\\.\\d+)?|2\\.13\\.4(?:\\.1)?)\\b");

    // NIS2-09: CORS / CSP / HSTS hazards
    private static final Pattern CORS_WILDCARD = Pattern.compile("(?i)(?:Access-Control-Allow-Origin[\"']?\\s*[:=]\\s*[\"']?\\*|\\b(?:allow[_-]?origins?|cors[_-]?origin)\\b[\"']?\\s*[:=]\\s*(?:\\[[\\s\"']*\\*[\\s\"']*\\]|[\"']\\*[\"']))");
    private static final Pattern CORS_CREDS_TRUE = Pattern.compile("(?i)(?:Access-Control-Allow-Credentials[\"']?\\s*[:=]\\s*[\"']?true\\b|\\b(?:allow[_-]?credentials|supports?[_-]?credentials|credentials)\\b[\"']?\\s*[:=]\\s*[\"']?true\\b)");
    private static final Pattern CSP_HEADER = Pattern.compile("(?i)Content-Security-Policy[\"']?\\s*[:=]\\s*[\"']?(.+)");
    private static final Pattern HSTS_DISABLED = Pattern.compile("(?i)(?:Strict-Transport-Security[\"']?\\s*[:=]\\s*[\"']?max-age\\s*=\\s*0\\b|\\b(?:hsts|hsts[_-]?enabled)\\b[\"']?\\s*[:=]\\s*[\"']?(?:false|off|0)\\b)");

    // NIS2-10: Dockerfile & Kubernetes root / privilege / secret risks
    private static final Pattern DOCKER_USER_ROOT = Pattern.compile("(?i)^\\s*USER\\s+(root|0)(?:\\s|:|$)");
    private static final Pattern DOCKER_USER_ANY = Pattern.compile("(?im)^\\s*USER\\s+(\\S+)");
    private static final Pattern DOCKER_ENV_SECRET = Pattern.compile("(?i)^\\s*(?:ENV|ARG)\\s+[A-Z0-9_]*(?:PASSWORD|SECRET|API_KEY|ACCESS_KEY|PRIVATE_KEY|TOKEN)\\s*[=\\s]\\s*[\"']?(?!\\$|\\{|<|changeme|example)([^\\s\"']{6,})");
    private static final Pattern DOCKER_ADD_HTTP = Pattern.compile("(?i)^\\s*ADD\\s+http://\\S+");
    private static final Pattern DOCKER_CHMOD_777 = Pattern.compile("(?i)\\bchmod\\s+(?:-R\\s+)?(?:0?777|a\\+rwx)\\b");

    private static final Pattern K8S_PRIVILEGED = Pattern.compile("(?i)^\\s*(privileged)\\s*:\\s*(true)\\b");
    private static final Pattern K8S_RUN_AS_NON_ROOT_FALSE = Pattern.compile("(?i)^\\s*(runAsNonRoot)\\s*:\\s*(false)\\b");
    private static final Pattern K8S_RUN_AS_USER_ZERO = Pattern.compile("(?i)^\\s*(runAsUser)\\s*:\\s*0(?:\\s|$)");
    private static final Pattern K8S_ALLOW_PRIV_ESC = Pattern.compile("(?i)^\\s*(allowPrivilegeEscalation)\\s*:\\s*(true)\\b");
    private static final Pattern K8S_HOST_NS = Pattern.compile("(?i)^\\s*(hostNetwork|hostPID|hostIPC)\\s*:\\s*(true)\\b");
    private static final Pattern K8S_WRITABLE_ROOTFS = Pattern.compile("(?i)^\\s*(readOnlyRootFilesystem)\\s*:\\s*(false)\\b");
    private static final Pattern K8S_SECRET_KV = Pattern.compile("(?i)^\\s+([a-zA-Z0-9._-]*(?:password|secret|token|api[_-]?key|private[_-]?key)[a-zA-Z0-9._-]*)\\s*:\\s*[\"']?(?!\\$|\\{\\{|<|REPLACE|CHANGE_ME)([^\\s\"']{6,})");

    // DORA-01..06
    private static final Pattern LEI_KV = Pattern.compile("(?i)\\b(?:provider[_-]?|entity[_-]?|vendor[_-]?|ict[_-]?)?lei(?:[_-]?code)?\\b[\"']?\\s*[:=]\\s*[\"']([0-9A-Za-z]{4,32})[\"']");
    private static final Pattern LEI_BARE_YAML = Pattern.compile("(?i)\\b(?:provider[_-]?|entity[_-]?|vendor[_-]?|ict[_-]?)?lei(?:[_-]?code)?\\s*:\\s*([0-9A-Za-z]{10,32})(?:\\s|$)");

    private static final Pattern DORA_INCIDENT_HOURS = Pattern.compile("(?i)\\b(initial[_-]?notification[_-]?hours|dora[_-]?initial[_-]?hours)\\b[\"']?\\s*[:=]\\s*[\"']?(\\d+)\\b");
    private static final Pattern DORA_INTERMEDIATE_HOURS = Pattern.compile("(?i)\\b(intermediate[_-]?report[_-]?hours|dora[_-]?intermediate[_-]?hours)\\b[\"']?\\s*[:=]\\s*[\"']?(\\d+)\\b");
    private static final Pattern DORA_FINAL_DAYS = Pattern.compile("(?i)\\b(final[_-]?report[_-]?days|dora[_-]?final[_-]?days)\\b[\"']?\\s*[:=]\\s*[\"']?(\\d+)\\b");

    private static final Pattern PENTEST_OFF = Pattern.compile("(?i)\\b(penetration[_-]?test(?:ing)?|tlpt[_-]?enabled|resilience[_-]?testing)\\b[\"']?\\s*[:=]\\s*[\"']?(false|disabled|off|none)\\b");
    private static final Pattern LAST_TEST_DATE = Pattern.compile("(?i)\\b(last[_-]?(?:tlpt|pentest|resilience[_-]?test)[_-]?date)\\b[\"']?\\s*[:=]\\s*[\"']?(\\d{4}-\\d{2}-\\d{2})[\"']?");

    private static final Pattern EXIT_MISSING = Pattern.compile("(?i)\\b(exit[_-]?(?:strategy|plan)(?:[_-]?status)?)\\b[\"']?\\s*[:=]\\s*[\"']?(none|missing|tbd|null|n/a|false)[\"']?(?:\\s|,|$)");
    private static final Pattern SINGLE_VENDOR = Pattern.compile("(?i)\\b(single[_-]?vendor[_-]?lock[_-]?in|substitutability)\\b[\"']?\\s*[:=]\\s*[\"']?(true|none|non[_-]?substitutable)[\"']?");

    private static final Pattern DR_DRILL_OFF = Pattern.compile("(?i)\\b(dr[_-]?drill[_-]?enabled|failover[_-]?tested|geo[_-]?redundancy|multi[_-]?az)\\b[\"']?\\s*[:=]\\s*[\"']?(false|disabled|off|none)\\b");
    private static final Pattern LAST_DR_DATE = Pattern.compile("(?i)\\b(last[_-]?dr[_-]?(?:drill|test)[_-]?date)\\b[\"']?\\s*[:=]\\s*[\"']?(\\d{4}-\\d{2}-\\d{2})[\"']?");

    private static final List<String> REQUIRED_ROI_KEYS = List.of(
            "lei", "critical", "substitut", "exit", "residency", "audit"
    );

    private Nis2DoraAnalyzer() {
    }

    public static boolean isScannable(String filePath, long byteLength, boolean isBinary) {
        if (isBinary || byteLength <= 0 || byteLength > MAX_FILE_BYTES || filePath == null || filePath.isBlank()) {
            return false;
        }
        String norm = filePath.replace('\\', '/').toLowerCase(Locale.ROOT);
        for (String seg : SKIP_SEGMENTS) {
            if (norm.contains(seg)) {
                return false;
            }
        }
        String base = norm.contains("/") ? norm.substring(norm.lastIndexOf('/') + 1) : norm;
        if (base.equals("dockerfile") || base.startsWith("dockerfile.")
                || base.equals("security.txt") || base.equals("sshd_config")
                || base.equals("nginx.conf") || base.equals("requirements.txt")
                || base.equals(".npmrc") || base.equals("pip.conf")) {
            return true;
        }
        for (String ext : SCANNABLE_EXTS) {
            if (base.endsWith(ext)) {
                return true;
            }
        }
        return false;
    }

    public static List<ComplianceFinding> analyze(String filePath, String text) {
        return analyze(filePath, text, LocalDate.now());
    }

    public static List<ComplianceFinding> analyze(String filePath, String text, LocalDate referenceDate) {
        List<ComplianceFinding> findings = new ArrayList<>();
        if (filePath == null || text == null || text.isBlank()) {
            return findings;
        }
        String normPath = filePath.replace('\\', '/').toLowerCase(Locale.ROOT);
        String base = normPath.contains("/") ? normPath.substring(normPath.lastIndexOf('/') + 1) : normPath;
        boolean isDockerfile = base.equals("dockerfile") || base.startsWith("dockerfile.");
        boolean isYaml = base.endsWith(".yml") || base.endsWith(".yaml");
        boolean isK8sManifest = isYaml && text.contains("apiVersion:") && text.contains("kind:");
        boolean isK8sSecret = isK8sManifest && Pattern.compile("(?m)^\\s*kind\\s*:\\s*Secret\\b").matcher(text).find();
        boolean isDepFile = base.equals("package.json") || base.equals("requirements.txt")
                || base.equals("pyproject.toml") || base.equals("pom.xml")
                || base.equals("build.gradle") || base.equals("build.gradle.kts")
                || base.equals(".npmrc") || base.equals("pip.conf");

        String[] lines = text.split("\\r?\\n", -1);
        int offset = 0;
        boolean inK8sStringData = false;
        boolean sawCorsWildcard = false;
        int corsWildcardLine = -1;
        int corsWildcardStart = 0;
        int corsWildcardLen = 1;
        boolean sawCorsCreds = false;

        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            int lineNum = i + 1;
            int lineStart = offset;
            // Compute exact line delimiter length so QuickFixPatch offsets stay exact for LF and CRLF
            int sepLen = 0;
            if (lineStart + line.length() < text.length()) {
                if (text.charAt(lineStart + line.length()) == '\r'
                        && lineStart + line.length() + 1 < text.length()
                        && text.charAt(lineStart + line.length() + 1) == '\n') {
                    sepLen = 2;
                } else {
                    sepLen = 1;
                }
            }
            offset = lineStart + line.length() + sepLen;

            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            if (isK8sSecret) {
                if (trimmed.equals("stringData:") || trimmed.startsWith("stringData:")) {
                    inK8sStringData = true;
                } else if (!line.startsWith(" ") && !line.startsWith("\t") && !trimmed.startsWith("#")) {
                    inK8sStringData = false;
                }
            }

            boolean isComment = trimmed.startsWith("#") || trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*");
            if (isComment) {
                continue;
            }

            // NIS2-01: Risk & Audit logging
            if (!isSuppressed(line, "NIS2-01")) {
                Matcher aud = AUDIT_DISABLED.matcher(line);
                if (aud.find()) {
                    List<QuickFixPatch> fixes = buildBooleanFlipFix("Enable audit logging (true)", line, lineStart, aud, 2, "true");
                    add(findings, "NIS2-01", "NIS2", "Art. 21(2)(a)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                            "Risk assessment or audit logging appears disabled.",
                            "Enable audit logging and document formal risk assessment controls (min. 365d retention).", fixes);
                } else if (SKIP_RISK_TRUE.matcher(line).find()) {
                    add(findings, "NIS2-01", "NIS2", "Art. 21(2)(a)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                            "Risk assessment or audit logging appears disabled.",
                            "Enable audit logging and remove risk-assessment bypass flags.", List.of());
                }
                Matcher ret = RETENTION_DAYS.matcher(line);
                if (ret.find()) {
                    int days = parseSafeInt(ret.group(1));
                    if (days >= 0 && days < 365) {
                        add(findings, "NIS2-01", "NIS2", "Art. 21(2)(a)", Severity.MEDIUM, filePath, lineNum, lineStart, line.length(),
                                "Audit log retention (" + days + " days) is below the recommended 365-day evidence baseline.",
                                "Increase audit log retention to at least 365 days for incident forensics.", List.of());
                    }
                }
            }

            // NIS2-02: Art. 23 Incident SLA
            if (!isSuppressed(line, "NIS2-02")) {
                Matcher sla = INCIDENT_SLA.matcher(line);
                if (sla.find()) {
                    int hours = parseSafeInt(sla.group(2));
                    boolean isEarly = sla.group(1).toLowerCase(Locale.ROOT).contains("early");
                    int maxH = isEarly ? 24 : 72;
                    if (hours > maxH) {
                        add(findings, "NIS2-02", "NIS2", "Art. 23", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                                "Incident reporting SLA (" + hours + "h) exceeds NIS2 " + maxH + "h limit.",
                                "Set early warning <= 24h and formal incident notification <= 72h.", List.of());
                    }
                }
            }

            // NIS2-03: Backup / DR / RTO / RPO
            if (!isSuppressed(line, "NIS2-03")) {
                Matcher bkp = BACKUP_DISABLED.matcher(line);
                if (bkp.find()) {
                    List<QuickFixPatch> fixes = buildBooleanFlipFix("Enable backups/encryption (true)", line, lineStart, bkp, 2, "true");
                    add(findings, "NIS2-03", "NIS2", "Art. 21(2)(c)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                            "Backups, backup encryption, or disaster recovery appears disabled.",
                            "Enable automated, encrypted, immutable backups and document recovery procedures.", fixes);
                }
                Matcher rto = RTO_RPO.matcher(line);
                if (rto.find()) {
                    int h = parseSafeInt(rto.group(2));
                    if (h > 24) {
                        add(findings, "NIS2-03", "NIS2", "Art. 21(2)(c)", Severity.MEDIUM, filePath, lineNum, lineStart, line.length(),
                                rto.group(1) + " (" + h + "h) exceeds 24h resilience target.",
                                "Reduce RTO/RPO <= 24h or document explicit board-approved recovery tolerance.", List.of());
                    }
                }
            }

            // NIS2-04: Supply chain pinning & unsigned flags
            if (!isSuppressed(line, "NIS2-04")) {
                Matcher latest = DOCKER_LATEST.matcher(line);
                if (latest.find() && (isDockerfile || isYaml)) {
                    add(findings, "NIS2-04", "NIS2", "Art. 21(2)(d)", Severity.MEDIUM, filePath, lineNum, lineStart, line.length(),
                            "Container image '" + latest.group(1) + ":latest' is unpinned (mutable supply-chain tag).",
                            "Pin container images by immutable version tag and SHA-256 digest (@sha256:...).", List.of());
                }
                Matcher uns = UNSIGNED_FLAG.matcher(line);
                if (uns.find()) {
                    List<QuickFixPatch> fixes = uns.group(2) != null
                            ? buildBooleanFlipFix("Require artifact signature/SBOM (true)", line, lineStart, uns, 2, "true")
                            : List.of();
                    add(findings, "NIS2-04", "NIS2", "Art. 21(2)(d)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                            "Artifact signature verification or SBOM enforcement is disabled.",
                            "Require signed artifacts and SBOM generation (CycloneDX/SPDX) in CI/CD.", fixes);
                }
            }

            // NIS2-05: Cryptography & TLS
            if (!isSuppressed(line, "NIS2-05")) {
                Matcher wtls = WEAK_TLS.matcher(line);
                if (wtls.find()) {
                    int s = lineStart + wtls.start(1);
                    int e = lineStart + wtls.end(1);
                    String matched = wtls.group(1);
                    QuickFixPatch fix = new QuickFixPatch("Upgrade protocol to TLSv1.3", s, e, matched, "TLSv1.3");
                    add(findings, "NIS2-05", "NIS2", "Art. 21(2)(h)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                            "Deprecated TLS/SSL protocol detected (" + matched + ").",
                            "Enforce TLS 1.2+ (preferably TLS 1.3) only.", List.of(fix));
                }
                Matcher tv = TLS_VERIFY_OFF.matcher(line);
                if (tv.find()) {
                    List<QuickFixPatch> fixes = tv.group(2) != null
                            ? buildBooleanFlipFix("Enable TLS certificate verification (true)", line, lineStart, tv, 2, "true")
                            : (tv.group(4) != null ? buildBooleanFlipFix("Disable InsecureSkipVerify (false)", line, lineStart, tv, 4, "false") : List.of());
                    add(findings, "NIS2-05", "NIS2", "Art. 21(2)(h)", Severity.CRITICAL, filePath, lineNum, lineStart, line.length(),
                            "TLS certificate verification is disabled (MITM exposure).",
                            "Remove verification bypass and configure a trusted CA bundle.", fixes);
                }
                if (WEAK_CRYPTO.matcher(line).find()) {
                    add(findings, "NIS2-05", "NIS2", "Art. 21(2)(h)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                            "Weak cryptographic algorithm or ECB mode configured.",
                            "Use SHA-256/SHA-384 and AES-256-GCM or ChaCha20-Poly1305.", List.of());
                }
            }

            // NIS2-06: MFA & Access Control
            if (!isSuppressed(line, "NIS2-06")) {
                Matcher mfa = MFA_OFF.matcher(line);
                if (mfa.find()) {
                    List<QuickFixPatch> fixes = buildBooleanFlipFix("Enforce MFA/RBAC (true)", line, lineStart, mfa, 2, "true");
                    add(findings, "NIS2-06", "NIS2", "Art. 21(2)(j)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                            "Multi-factor authentication (MFA) or RBAC appears disabled.",
                            "Enforce phishing-resistant MFA and least-privilege RBAC for all privileged access.", fixes);
                }
                if (AUTH_BYPASS.matcher(line).find()) {
                    add(findings, "NIS2-06", "NIS2", "Art. 21(2)(j)", Severity.CRITICAL, filePath, lineNum, lineStart, line.length(),
                            "Authentication bypass, anonymous access, or root SSH login enabled.",
                            "Require authenticated non-root access with key-based SSH and MFA.", List.of());
                }
            }

            // NIS2-08: Dependency & known-CVE hygiene
            if (isDepFile && !isSuppressed(line, "NIS2-08")) {
                if (base.equals("package.json")) {
                    Matcher wc = PKG_WILDCARD_JSON.matcher(line);
                    if (wc.find()) {
                        add(findings, "NIS2-08", "NIS2", "Art. 21(2)(d)", Severity.MEDIUM, filePath, lineNum, lineStart, line.length(),
                                "Unpinned wildcard dependency '" + wc.group(1) + ": " + wc.group(2) + "' exposes supply chain to silent drift.",
                                "Pin an exact SemVer version and commit a verified lockfile + CycloneDX/SPDX SBOM.", List.of());
                    }
                }
                if (HTTP_REGISTRY.matcher(line).find()) {
                    add(findings, "NIS2-08", "NIS2", "Art. 21(2)(d)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                            "Insecure plaintext http:// package registry URL configured.",
                            "Use https:// package registries with TLS verification enabled.", List.of());
                }
                checkKnownCve(line, filePath, lineNum, lineStart, findings);
            }

            // NIS2-09: CORS / CSP / HSTS hazards
            if (!isSuppressed(line, "NIS2-09")) {
                if (CORS_WILDCARD.matcher(line).find()) {
                    sawCorsWildcard = true;
                    if (corsWildcardLine < 0) {
                        corsWildcardLine = lineNum;
                        corsWildcardStart = lineStart;
                        corsWildcardLen = line.length();
                    }
                }
                if (CORS_CREDS_TRUE.matcher(line).find()) {
                    sawCorsCreds = true;
                }
                Matcher csp = CSP_HEADER.matcher(line);
                if (csp.find()) {
                    String val = csp.group(1).toLowerCase(Locale.ROOT);
                    if (val.contains("unsafe-eval") || (val.contains("script-src") && (val.contains("unsafe-inline") || val.contains("script-src *")))) {
                        add(findings, "NIS2-09", "NIS2", "Art. 21(2)(h)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                                "Weak Content-Security-Policy permits unsafe script execution ('unsafe-eval', 'unsafe-inline', or wildcard script-src).",
                                "Remove 'unsafe-eval'/'unsafe-inline' and restrict script-src using nonces or SHA-256 hashes.", List.of());
                    }
                }
                if (HSTS_DISABLED.matcher(line).find()) {
                    add(findings, "NIS2-09", "NIS2", "Art. 21(2)(h)", Severity.MEDIUM, filePath, lineNum, lineStart, line.length(),
                            "HTTP Strict-Transport-Security (HSTS) is disabled or max-age=0.",
                            "Configure Strict-Transport-Security: max-age=31536000; includeSubDomains.", List.of());
                }
            }

            // NIS2-10: Dockerfile & Kubernetes root / privilege / secret risks
            if (isDockerfile && !isSuppressed(line, "NIS2-10")) {
                if (DOCKER_USER_ROOT.matcher(line).find()) {
                    add(findings, "NIS2-10", "NIS2", "Art. 21(2)(j)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                            "Dockerfile switches container runtime to privileged USER root (UID 0).",
                            "Create and switch to a dedicated non-root USER (e.g., USER 10001:10001).", List.of());
                }
                if (DOCKER_ENV_SECRET.matcher(line).find()) {
                    add(findings, "NIS2-10", "NIS2", "Art. 21(2)(j)", Severity.CRITICAL, filePath, lineNum, lineStart, line.length(),
                            "Hardcoded credential or secret baked into Dockerfile ENV/ARG layer.",
                            "Pass secrets at runtime via secret mounts (--mount=type=secret) or vault injection — never ENV/ARG.", List.of());
                }
                if (DOCKER_ADD_HTTP.matcher(line).find()) {
                    add(findings, "NIS2-10", "NIS2", "Art. 21(2)(d)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                            "Dockerfile uses plaintext 'ADD http://' without TLS or checksum verification.",
                            "Fetch build artifacts over HTTPS and verify SHA-256 digests before unpacking.", List.of());
                }
                if (DOCKER_CHMOD_777.matcher(line).find()) {
                    add(findings, "NIS2-10", "NIS2", "Art. 21(2)(j)", Severity.MEDIUM, filePath, lineNum, lineStart, line.length(),
                            "World-writable file permissions (chmod 777) weaken container isolation.",
                            "Restrict permissions to least privilege (e.g., chmod 640 / 750).", List.of());
                }
            }
            if (isK8sManifest && !isSuppressed(line, "NIS2-10")) {
                Matcher kp = K8S_PRIVILEGED.matcher(line);
                if (kp.find()) {
                    List<QuickFixPatch> fixes = buildBooleanFlipFix("Set privileged: false", line, lineStart, kp, 2, "false");
                    add(findings, "NIS2-10", "NIS2", "Art. 21(2)(j)", Severity.CRITICAL, filePath, lineNum, lineStart, line.length(),
                            "Kubernetes container runs with privileged: true (host kernel breakout risk).",
                            "Set securityContext.privileged: false and drop ALL Linux capabilities.", fixes);
                }
                Matcher krnr = K8S_RUN_AS_NON_ROOT_FALSE.matcher(line);
                if (krnr.find()) {
                    List<QuickFixPatch> fixes = buildBooleanFlipFix("Set runAsNonRoot: true", line, lineStart, krnr, 2, "true");
                    add(findings, "NIS2-10", "NIS2", "Art. 21(2)(j)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                            "Kubernetes securityContext allows root execution (runAsNonRoot: false).",
                            "Set securityContext.runAsNonRoot: true and specify a non-zero runAsUser.", fixes);
                }
                if (K8S_RUN_AS_USER_ZERO.matcher(line).find()) {
                    add(findings, "NIS2-10", "NIS2", "Art. 21(2)(j)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                            "Kubernetes pod/container explicitly runs as UID 0 (runAsUser: 0).",
                            "Set runAsUser to a non-root UID (e.g., 10001) with runAsNonRoot: true.", List.of());
                }
                Matcher kpe = K8S_ALLOW_PRIV_ESC.matcher(line);
                if (kpe.find()) {
                    List<QuickFixPatch> fixes = buildBooleanFlipFix("Set allowPrivilegeEscalation: false", line, lineStart, kpe, 2, "false");
                    add(findings, "NIS2-10", "NIS2", "Art. 21(2)(j)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                            "Kubernetes container permits privilege escalation (allowPrivilegeEscalation: true).",
                            "Set securityContext.allowPrivilegeEscalation: false.", fixes);
                }
                Matcher khn = K8S_HOST_NS.matcher(line);
                if (khn.find()) {
                    add(findings, "NIS2-10", "NIS2", "Art. 21(2)(j)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                            "Kubernetes workload shares host namespace (" + khn.group(1) + ": true).",
                            "Disable hostNetwork/hostPID/hostIPC unless formally approved with compensating controls.", List.of());
                }
                if (K8S_WRITABLE_ROOTFS.matcher(line).find()) {
                    add(findings, "NIS2-10", "NIS2", "Art. 21(2)(j)", Severity.MEDIUM, filePath, lineNum, lineStart, line.length(),
                            "Kubernetes container root filesystem is writable (readOnlyRootFilesystem: false).",
                            "Set readOnlyRootFilesystem: true and mount emptyDir for temporary scratch paths.", List.of());
                }
                if (inK8sStringData && K8S_SECRET_KV.matcher(line).find()) {
                    add(findings, "NIS2-10", "NIS2", "Art. 21(2)(j)", Severity.CRITICAL, filePath, lineNum, lineStart, line.length(),
                            "Plaintext credential committed inside Kubernetes Secret stringData manifest.",
                            "Use External Secrets Operator, SealedSecrets, or SOPS — never commit plaintext Secret values.", List.of());
                }
            }

            // DORA-01: ISO 17442 LEI Checksum (JSON/YAML/TOML/properties)
            if (!isSuppressed(line, "DORA-01")) {
                checkLeiMatcher(LEI_KV.matcher(line), findings, filePath, lineNum, lineStart, line.length());
                checkLeiMatcher(LEI_BARE_YAML.matcher(line), findings, filePath, lineNum, lineStart, line.length());
            }

            // DORA-03: ICT Incident Classification timelines
            if (!isSuppressed(line, "DORA-03")) {
                Matcher di = DORA_INCIDENT_HOURS.matcher(line);
                if (di.find()) {
                    int h = parseSafeInt(di.group(2));
                    if (h > 4) {
                        add(findings, "DORA-03", "DORA", "Art. 19(4)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                                "DORA initial incident notification (" + h + "h) exceeds 4h target after classification.",
                                "Configure initial major-incident notification within 4h of classification.", List.of());
                    }
                }
                Matcher dm = DORA_INTERMEDIATE_HOURS.matcher(line);
                if (dm.find()) {
                    int h = parseSafeInt(dm.group(2));
                    if (h > 72) {
                        add(findings, "DORA-03", "DORA", "Art. 19(4)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                                "DORA intermediate incident report (" + h + "h) exceeds 72h limit.",
                                "Configure intermediate report submission within 72h.", List.of());
                    }
                }
                Matcher df = DORA_FINAL_DAYS.matcher(line);
                if (df.find()) {
                    int d = parseSafeInt(df.group(2));
                    if (d > 30) {
                        add(findings, "DORA-03", "DORA", "Art. 19(4)", Severity.MEDIUM, filePath, lineNum, lineStart, line.length(),
                                "DORA final incident report deadline (" + d + "d) exceeds 1-month (30d) ceiling.",
                                "Configure final incident report submission within 1 month (<= 30 days).", List.of());
                    }
                }
            }

            // DORA-04: TLPT / Resilience testing
            if (!isSuppressed(line, "DORA-04")) {
                if (PENTEST_OFF.matcher(line).find()) {
                    add(findings, "DORA-04", "DORA", "Art. 24-27", Severity.MEDIUM, filePath, lineNum, lineStart, line.length(),
                            "Digital operational resilience testing / TLPT appears disabled.",
                            "Schedule annual resilience tests (and 3-year TLPT for in-scope entities).", List.of());
                }
                Matcher ltd = LAST_TEST_DATE.matcher(line);
                if (ltd.find()) {
                    checkStaleDate(ltd.group(2), referenceDate, "DORA-04", "DORA", "Art. 24",
                            "Last resilience/penetration test", filePath, lineNum, lineStart, line.length(), findings);
                }
            }

            // DORA-05: Exit Strategy / Vendor Concentration
            if (!isSuppressed(line, "DORA-05")) {
                if (EXIT_MISSING.matcher(line).find()) {
                    add(findings, "DORA-05", "DORA", "Art. 28(8)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                            "ICT third-party exit strategy is missing or marked TBD/none.",
                            "Document a tested exit and transition plan for critical/important ICT providers.", List.of());
                }
                if (SINGLE_VENDOR.matcher(line).find()) {
                    add(findings, "DORA-05", "DORA", "Art. 29", Severity.MEDIUM, filePath, lineNum, lineStart, line.length(),
                            "Single-vendor concentration / non-substitutable ICT dependency flagged.",
                            "Assess concentration risk and establish fallback/multi-provider alternatives.", List.of());
                }
            }

            // DORA-06: ICT DR Drills & Redundancy
            if (!isSuppressed(line, "DORA-06")) {
                if (DR_DRILL_OFF.matcher(line).find()) {
                    add(findings, "DORA-06", "DORA", "Art. 11-12", Severity.MEDIUM, filePath, lineNum, lineStart, line.length(),
                            "ICT failover drill, geo-redundancy, or multi-AZ resilience appears disabled.",
                            "Enable multi-AZ / geo-redundant failover and schedule annual documented DR drills.", List.of());
                }
                Matcher drd = LAST_DR_DATE.matcher(line);
                if (drd.find()) {
                    checkStaleDate(drd.group(2), referenceDate, "DORA-06", "DORA", "Art. 11-12",
                            "Last DR failover drill", filePath, lineNum, lineStart, line.length(), findings);
                }
            }
        }

        // File-level NIS2-09: Wildcard CORS combined with credentials
        if (sawCorsWildcard && sawCorsCreds && !isFileSuppressed(text, "NIS2-09")) {
            add(findings, "NIS2-09", "NIS2", "Art. 21(2)(h)", Severity.CRITICAL, filePath, corsWildcardLine, corsWildcardStart, corsWildcardLen,
                    "Wildcard CORS origin ('*') combined with credentials enabled allows cross-origin session theft.",
                    "Replace '*' with an explicit allowlist of trusted HTTPS origins.", List.of());
        }

        // File-level NIS2-10: Dockerfile missing any non-root USER instruction
        if (isDockerfile && !isFileSuppressed(text, "NIS2-10")) {
            Matcher uAny = DOCKER_USER_ANY.matcher(text);
            boolean hasAnyUser = false;
            String lastUser = null;
            while (uAny.find()) {
                hasAnyUser = true;
                lastUser = uAny.group(1).trim().toLowerCase(Locale.ROOT);
            }
            if (!hasAnyUser && text.toUpperCase(Locale.ROOT).contains("FROM ")) {
                add(findings, "NIS2-10", "NIS2", "Art. 21(2)(j)", Severity.MEDIUM, filePath, 1, 0, Math.min(lines[0].length(), 60),
                        "Dockerfile declares no non-root USER instruction (defaults to UID 0 root at runtime).",
                        "Add a dedicated non-root user and 'USER 10001:10001' before ENTRYPOINT/CMD.", List.of());
            } else if (hasAnyUser && lastUser != null && !lastUser.equals("root") && !lastUser.equals("0")) {
                // Final stage drops privileges cleanly — already handled per-line if an explicit USER root appeared
            }
        }

        // File-level NIS2-07: RFC 9116 security.txt validation
        if (base.equals("security.txt") && !isFileSuppressed(text, "NIS2-07")) {
            Matcher c = SEC_CONTACT.matcher(text);
            if (!c.find()) {
                add(findings, "NIS2-07", "NIS2", "Art. 21(2)(e) / RFC 9116", Severity.HIGH, filePath, 1, 0, Math.min(text.length(), 40),
                        "security.txt is missing a mandatory RFC 9116 'Contact:' field.",
                        "Add 'Contact: mailto:security@your-domain.tld' or an https:// disclosure URI.", List.of());
            } else if (c.group(1).toLowerCase(Locale.ROOT).startsWith("http://")) {
                add(findings, "NIS2-07", "NIS2", "Art. 21(2)(e) / RFC 9116", Severity.HIGH, filePath, 1, c.start(1), c.group(1).length(),
                        "security.txt 'Contact:' uses insecure plaintext http:// URI (RFC 9116 requires https:// or mailto:).",
                        "Switch Contact URI to https:// or mailto:.", List.of());
            }
            Matcher exp = SEC_EXPIRES.matcher(text);
            if (!exp.find()) {
                add(findings, "NIS2-07", "NIS2", "Art. 21(2)(e) / RFC 9116", Severity.HIGH, filePath, 1, 0, Math.min(text.length(), 40),
                        "security.txt is missing a mandatory RFC 9116 'Expires:' ISO-8601 timestamp.",
                        "Add 'Expires: YYYY-MM-DDTHH:MM:SSZ' (<= 1 year in the future).", List.of());
            } else {
                String ts = exp.group(1).trim();
                try {
                    LocalDate expDate = OffsetDateTime.parse(ts).toLocalDate();
                    if (expDate.isBefore(referenceDate)) {
                        add(findings, "NIS2-07", "NIS2", "Art. 21(2)(e) / RFC 9116", Severity.HIGH, filePath, 1, exp.start(1), ts.length(),
                                "security.txt 'Expires:' timestamp (" + ts + ") is expired.",
                                "Renew Expires timestamp to a valid future UTC ISO-8601 date.", List.of());
                    }
                } catch (DateTimeParseException ex) {
                    add(findings, "NIS2-07", "NIS2", "Art. 21(2)(e) / RFC 9116", Severity.MEDIUM, filePath, 1, exp.start(1), ts.length(),
                            "security.txt 'Expires:' timestamp (" + ts + ") is not valid RFC 3339 / ISO-8601.",
                            "Format Expires as e.g. 'Expires: 2027-12-31T23:59:59Z'.", List.of());
                }
            }
            Matcher can = SEC_CANONICAL.matcher(text);
            if (!can.find()) {
                add(findings, "NIS2-07", "NIS2", "Art. 21(2)(e) / RFC 9116", Severity.MEDIUM, filePath, 1, 0, Math.min(text.length(), 40),
                        "security.txt is missing recommended 'Canonical:' HTTPS URL.",
                        "Add 'Canonical: https://your-domain.tld/.well-known/security.txt'.", List.of());
            } else if (can.group(1).toLowerCase(Locale.ROOT).startsWith("http://")) {
                add(findings, "NIS2-07", "NIS2", "Art. 21(2)(e) / RFC 9116", Severity.HIGH, filePath, 1, can.start(1), can.group(1).length(),
                        "security.txt 'Canonical:' must use https:// (found http://).",
                        "Change Canonical URL to https://.", List.of());
            }
        }

        // File-level DORA-02: CSV Register of Information (RoI) header completeness + LEI cell verification
        if (base.endsWith(".csv") && lines.length > 0 && !isFileSuppressed(text, "DORA-02")) {
            String headerLower = lines[0].toLowerCase(Locale.ROOT);
            boolean looksLikeRoi = (headerLower.contains("lei") || headerLower.contains("vendor") || headerLower.contains("provider"))
                    && (headerLower.contains("ict") || headerLower.contains("dora") || headerLower.contains("roi") || headerLower.contains("critical") || normPath.contains("roi") || normPath.contains("dora"));
            if (looksLikeRoi) {
                List<String> missing = new ArrayList<>();
                for (String req : REQUIRED_ROI_KEYS) {
                    if (!headerLower.contains(req)) {
                        missing.add(req);
                    }
                }
                if (!missing.isEmpty()) {
                    add(findings, "DORA-02", "DORA", "Art. 28(3)", Severity.HIGH, filePath, 1, 0, Math.min(lines[0].length(), 80),
                            "DORA Register of Information CSV is missing column(s) matching: " + String.join(", ", missing) + ".",
                            "Include LEI, critical function, substitutability, exit strategy, data residency, and audit-rights fields.", List.of());
                }
                String[] headers = lines[0].split("[,;]", -1);
                int leiCol = -1;
                for (int c = 0; c < headers.length; c++) {
                    String h = headers[c].replace("\"", "").trim().toLowerCase(Locale.ROOT);
                    if (h.equals("lei") || h.endsWith("_lei") || h.contains("lei_code") || h.contains("lei ")) {
                        leiCol = c;
                        break;
                    }
                }
                if (leiCol >= 0) {
                    int rowOff = lines[0].length() + 1;
                    for (int r = 1; r < lines.length; r++) {
                        String row = lines[r];
                        if (!row.trim().isEmpty()) {
                            String[] cols = row.split("[,;]", -1);
                            if (leiCol < cols.length) {
                                String cell = cols[leiCol].replace("\"", "").trim();
                                if (!cell.isEmpty()) {
                                    LeiValidator.Result res = LeiValidator.validate(cell);
                                    if (!res.valid()) {
                                        add(findings, "DORA-01", "DORA", "Art. 28(3)", Severity.HIGH, filePath, r + 1, rowOff, row.length(),
                                                "Invalid ISO 17442 LEI '" + cell + "': " + res.reason(),
                                                "Provide a valid 20-character ISO 17442 LEI verified via GLEIF.", List.of());
                                    }
                                }
                            }
                        }
                        rowOff += row.length() + 1;
                    }
                }
            }
        }

        // File-level NIS2-04: SBOM JSON format check
        if (base.endsWith(".json") && (base.contains("sbom") || base.contains("bom")) && !isFileSuppressed(text, "NIS2-04")) {
            if (!text.contains("\"bomFormat\"") && !text.contains("\"spdxVersion\"")) {
                add(findings, "NIS2-04", "NIS2", "Art. 21(2)(d)", Severity.MEDIUM, filePath, 1, 0, Math.min(text.length(), 40),
                        "SBOM JSON file lacks standard 'bomFormat' (CycloneDX) or 'spdxVersion' (SPDX) header.",
                        "Emit standards-compliant CycloneDX 1.5+ or SPDX 2.3+ SBOM artifacts.", List.of());
            }
        }

        return findings;
    }

    private static void checkKnownCve(String line, String filePath, int lineNum, int lineStart, List<ComplianceFinding> out) {
        Matcher m1 = CVE_LOG4J.matcher(line);
        if (m1.find()) {
            add(out, "NIS2-08", "NIS2", "Art. 21(2)(e)", Severity.CRITICAL, filePath, lineNum, lineStart, line.length(),
                    "Vulnerable log4j-core " + m1.group(1) + " detected (CVE-2021-44228 Log4Shell RCE).",
                    "Upgrade org.apache.logging.log4j:log4j-core to >= 2.17.1 (or 2.24.x).", List.of());
        }
        Matcher m2 = CVE_SPRING.matcher(line);
        if (m2.find()) {
            add(out, "NIS2-08", "NIS2", "Art. 21(2)(e)", Severity.CRITICAL, filePath, lineNum, lineStart, line.length(),
                    "Vulnerable Spring Framework " + m2.group(1) + " detected (CVE-2022-22965 Spring4Shell).",
                    "Upgrade Spring Framework to >= 5.3.18 / 6.1+.", List.of());
        }
        Matcher m3 = CVE_LODASH.matcher(line);
        if (m3.find()) {
            add(out, "NIS2-08", "NIS2", "Art. 21(2)(e)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                    "Vulnerable lodash " + m3.group(1) + " detected (CVE-2021-23337 / prototype pollution).",
                    "Upgrade lodash to >= 4.17.21.", List.of());
        }
        Matcher m4 = CVE_MINIMIST.matcher(line);
        if (m4.find()) {
            add(out, "NIS2-08", "NIS2", "Art. 21(2)(e)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                    "Vulnerable minimist " + m4.group(1) + " detected (CVE-2021-44906 prototype pollution).",
                    "Upgrade minimist to >= 1.2.6.", List.of());
        }
        Matcher m5 = CVE_PYYAML.matcher(line);
        if (m5.find()) {
            add(out, "NIS2-08", "NIS2", "Art. 21(2)(e)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                    "Vulnerable PyYAML " + m5.group(1) + " detected (CVE-2020-14343 arbitrary code execution).",
                    "Upgrade PyYAML to >= 5.4 (or 6.0.2+) and always use yaml.safe_load.", List.of());
        }
        Matcher m6 = CVE_JACKSON.matcher(line);
        if (m6.find()) {
            add(out, "NIS2-08", "NIS2", "Art. 21(2)(e)", Severity.HIGH, filePath, lineNum, lineStart, line.length(),
                    "Vulnerable jackson-databind " + m6.group(1) + " detected (CVE-2022-42003 DoS).",
                    "Upgrade com.fasterxml.jackson.core:jackson-databind to >= 2.13.4.2 (or 2.18+).", List.of());
        }
    }

    private static void checkStaleDate(String dateStr, LocalDate referenceDate, String ruleId, String reg, String art,
                                       String label, String filePath, int lineNum, int lineStart, int lineLen,
                                       List<ComplianceFinding> findings) {
        try {
            LocalDate testDate = LocalDate.parse(dateStr);
            long ageDays = ChronoUnit.DAYS.between(testDate, referenceDate);
            if (ageDays > 365) {
                add(findings, ruleId, reg, art, Severity.MEDIUM, filePath, lineNum, lineStart, lineLen,
                        label + " (" + testDate + ") is " + ageDays + " days old (> 365d).",
                        "Execute and document an updated operational resilience / DR test.", List.of());
            }
        } catch (DateTimeParseException ignored) {
            // ignore malformed non-date tokens
        }
    }

    private static boolean isSuppressed(String line, String ruleId) {
        int idx = line.indexOf("nis2-dora-ignore");
        if (idx < 0) {
            return false;
        }
        String rest = line.substring(idx + "nis2-dora-ignore".length()).trim();
        if (rest.startsWith(":")) {
            return rest.toUpperCase(Locale.ROOT).contains(ruleId.toUpperCase(Locale.ROOT));
        }
        return true;
    }

    private static boolean isFileSuppressed(String text, String ruleId) {
        if (!text.contains("nis2-dora-ignore")) {
            return false;
        }
        for (String line : text.split("\\r?\\n", -1)) {
            if (isSuppressed(line, ruleId)) {
                return true;
            }
        }
        return false;
    }

    private static List<QuickFixPatch> buildBooleanFlipFix(String description, String line, int lineStart, Matcher m, int valGroup, String replacement) {
        int gs = m.start(valGroup);
        int ge = m.end(valGroup);
        if (gs < 0 || ge <= gs || ge > line.length()) {
            return List.of();
        }
        String slice = line.substring(gs, ge);
        if (slice.equalsIgnoreCase(replacement)) {
            return List.of();
        }
        return List.of(new QuickFixPatch(description, lineStart + gs, lineStart + ge, slice, replacement));
    }

    private static void checkLeiMatcher(Matcher m, List<ComplianceFinding> out, String filePath, int lineNum, int lineStart, int lineLen) {
        while (m.find()) {
            String candidate = m.group(1);
            LeiValidator.Result res = LeiValidator.validate(candidate);
            if (!res.valid()) {
                add(out, "DORA-01", "DORA", "Art. 28(3)", Severity.HIGH, filePath, lineNum, lineStart, lineLen,
                        "Invalid ISO 17442 LEI '" + candidate + "': " + res.reason(),
                        "Replace with a valid 20-character ISO 17442 LEI passing Mod 97-10.", List.of());
            }
        }
    }

    private static int parseSafeInt(String s) {
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static void add(List<ComplianceFinding> list, String ruleId, String reg, String art, Severity sev,
                            String path, int line, int start, int len, String msg, String fix, List<QuickFixPatch> patches) {
        list.add(new ComplianceFinding(ruleId, reg, art, sev, path, line, start, start + Math.max(len, 1), msg, fix, patches));
    }
}
