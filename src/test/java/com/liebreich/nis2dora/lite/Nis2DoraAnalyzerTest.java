package com.liebreich.nis2dora.lite;

import com.liebreich.nis2dora.lite.domain.ComplianceFinding;
import com.liebreich.nis2dora.lite.domain.Nis2DoraAnalyzer;
import com.liebreich.nis2dora.lite.domain.Severity;
import org.junit.jupiter.api.Test;

import java.time.LocalDate;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class Nis2DoraAnalyzerTest {

    private static final LocalDate REF_DATE = LocalDate.of(2026, 12, 25);

    @Test
    void detectsDisabledAuditLoggingAndShortRetention() {
        String yml = "audit_logging: false\naudit_retention_days: 90\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("app.yml", yml, REF_DATE);
        assertEquals(2, found.stream().filter(f -> f.ruleId().equals("NIS2-01")).count());
    }

    @Test
    void detectsSkipRiskAssessmentBypass() {
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("policy.yml", "skip_risk_assessment: true\n", REF_DATE);
        assertTrue(found.stream().anyMatch(f -> f.ruleId().equals("NIS2-01")));
    }

    @Test
    void detectsNis2IncidentSlaViolations() {
        String yml = "early_warning_hours: 36\nincident_notification_hours: 96\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("sla.yaml", yml, REF_DATE);
        assertEquals(2, found.stream().filter(f -> f.ruleId().equals("NIS2-02")).count());
    }

    @Test
    void acceptsCompliantNis2IncidentSlas() {
        String yml = "early_warning_hours: 24\nincident_notification_hours: 72\n";
        assertTrue(Nis2DoraAnalyzer.analyze("sla.yaml", yml, REF_DATE).isEmpty());
    }

    @Test
    void detectsDisabledBackupsAndExcessiveRto() {
        String yml = "backups_enabled: false\nrto_hours: 48\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("dr.yaml", yml, REF_DATE);
        assertEquals(2, found.stream().filter(f -> f.ruleId().equals("NIS2-03")).count());
    }

    @Test
    void detectsUnpinnedLatestImageAndUnsignedArtifacts() {
        String yml = "image: ghcr.io/acme/pay:latest\nverify_signature: false\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("docker-compose.yml", yml, REF_DATE);
        assertEquals(2, found.stream().filter(f -> f.ruleId().equals("NIS2-04")).count());
    }

    @Test
    void detectsMalformedSbomJsonWithoutCycloneDxOrSpdxHeader() {
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("service-sbom.json", "{\"components\":[]}", REF_DATE);
        assertTrue(found.stream().anyMatch(f -> f.ruleId().equals("NIS2-04")));
    }

    @Test
    void acceptsValidCycloneDxAndSpdxSbomJson() {
        assertTrue(Nis2DoraAnalyzer.analyze("sbom.json", "{\"bomFormat\":\"CycloneDX\"}", REF_DATE).isEmpty());
        assertTrue(Nis2DoraAnalyzer.analyze("app-bom.json", "{\"spdxVersion\":\"SPDX-2.3\"}", REF_DATE).isEmpty());
    }

    @Test
    void detectsWeakTlsDisabledVerifyAndWeakCipher() {
        String yml = "tls_version: TLSv1.0\nrejectUnauthorized: false\ncipher: RC4\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("tls.yaml", yml, REF_DATE);
        assertEquals(3, found.stream().filter(f -> f.ruleId().equals("NIS2-05")).count());
        assertTrue(found.stream().anyMatch(f -> f.severity() == Severity.CRITICAL));
    }

    @Test
    void detectsMfaOffAndPermitRootLogin() {
        String cfg = "mfa_required: false\nPermitRootLogin yes\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("sshd_config", cfg, REF_DATE);
        assertEquals(2, found.stream().filter(f -> f.ruleId().equals("NIS2-06")).count());
    }

    @Test
    void securityTxtMissingContactExpiresAndCanonical() {
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze(".well-known/security.txt", "Preferred-Languages: de, en\n", REF_DATE);
        assertEquals(3, found.stream().filter(f -> f.ruleId().equals("NIS2-07")).count());
    }

    @Test
    void securityTxtExpiredTimestampAndInsecureHttpContact() {
        String txt = "Contact: http://example.com/sec\nExpires: 2025-01-01T00:00:00Z\nCanonical: http://example.com/.well-known/security.txt\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("security.txt", txt, REF_DATE);
        assertEquals(3, found.stream().filter(f -> f.ruleId().equals("NIS2-07")).count());
    }

    @Test
    void securityTxtValidRfc9116ProducesZeroFindings() {
        String txt = "Contact: mailto:security@example.com\nExpires: 2027-12-31T23:59:59Z\nCanonical: https://example.com/.well-known/security.txt\n";
        assertTrue(Nis2DoraAnalyzer.analyze(".well-known/security.txt", txt, REF_DATE).isEmpty());
    }

    @Test
    void detectsPackageJsonWildcardsAndVulnerableLodashMinimist() {
        String pkg = "{\"dependencies\":{\"express\":\"*\",\"lodash\":\"4.17.20\",\"minimist\":\"1.2.5\"}}";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("package.json", pkg, REF_DATE);
        assertEquals(3, found.stream().filter(f -> f.ruleId().equals("NIS2-08")).count());
    }

    @Test
    void detectsLog4ShellSpring4ShellAndJacksonCvesInGradle() {
        String gradle = "implementation(\"org.apache.logging.log4j:log4j-core:2.14.1\")\n"
                + "implementation(\"org.springframework:spring-beans:5.3.17\")\n"
                + "implementation(\"com.fasterxml.jackson.core:jackson-databind:2.13.4\")\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("build.gradle.kts", gradle, REF_DATE);
        assertEquals(3, found.stream().filter(f -> f.ruleId().equals("NIS2-08")).count());
    }

    @Test
    void detectsPyYamlCveAndInsecureHttpRegistry() {
        String req = "index-url = http://pypi.insecure.example/simple\npyyaml==5.3.1\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("requirements.txt", req, REF_DATE);
        assertEquals(2, found.stream().filter(f -> f.ruleId().equals("NIS2-08")).count());
    }

    @Test
    void acceptsPatchedDependenciesWithZeroCveFindings() {
        String pkg = "{\"dependencies\":{\"lodash\":\"4.17.21\",\"minimist\":\"1.2.8\"}}";
        assertTrue(Nis2DoraAnalyzer.analyze("package.json", pkg, REF_DATE).isEmpty());
    }

    @Test
    void detectsCorsWildcardWithCredentials() {
        String cfg = "Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("nginx.conf", cfg, REF_DATE);
        assertTrue(found.stream().anyMatch(f -> f.ruleId().equals("NIS2-09") && f.severity() == Severity.CRITICAL));
    }

    @Test
    void detectsWeakCspAndDisabledHsts() {
        String cfg = "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-eval'\n"
                + "Strict-Transport-Security: max-age=0\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("headers.conf", cfg, REF_DATE);
        assertEquals(2, found.stream().filter(f -> f.ruleId().equals("NIS2-09")).count());
    }

    @Test
    void detectsDockerfileRootUserEnvSecretAddHttpAndChmod777() {
        String df = "FROM alpine:3.20\n"
                + "USER root\n"
                + "ENV DB_PASSWORD=SuperSecretProd99\n"
                + "ADD http://mirror.example.org/app.tar.gz /app/\n"
                + "RUN chmod 777 /app\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("Dockerfile", df, REF_DATE);
        assertEquals(4, found.stream().filter(f -> f.ruleId().equals("NIS2-10")).count());
    }

    @Test
    void detectsDockerfileMissingNonRootUser() {
        String df = "FROM eclipse-temurin:21-jre-alpine@sha256:abcdef0123456789\nCOPY app.jar /app/app.jar\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("Dockerfile", df, REF_DATE);
        assertEquals(1, found.stream().filter(f -> f.ruleId().equals("NIS2-10")).count());
    }

    @Test
    void detectsKubernetesPrivilegedRunAsRootHostNetworkAndPlaintextSecret() {
        String k8s = "apiVersion: apps/v1\nkind: Deployment\nspec:\n"
                + "  hostNetwork: true\n"
                + "  securityContext:\n"
                + "    privileged: true\n"
                + "    runAsNonRoot: false\n"
                + "    runAsUser: 0\n"
                + "    allowPrivilegeEscalation: true\n"
                + "    readOnlyRootFilesystem: false\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("k8s/deploy.yaml", k8s, REF_DATE);
        assertEquals(6, found.stream().filter(f -> f.ruleId().equals("NIS2-10")).count());

        String secret = "apiVersion: v1\nkind: Secret\nstringData:\n  db_password: LiveProdPassword123\n";
        List<ComplianceFinding> secFound = Nis2DoraAnalyzer.analyze("k8s/secret.yaml", secret, REF_DATE);
        assertEquals(1, secFound.stream().filter(f -> f.ruleId().equals("NIS2-10") && f.severity() == Severity.CRITICAL).count());
    }

    @Test
    void detectsDoraRoiCsvMissingColumnsAndBadLeiCell() {
        String csv = "vendor_name,ict_service,lei\nAcme Cloud,Core API,529900T8BM49AURSDO00\nGood Bank,Pay,529900T8BM49AURSDO55\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("dora_roi.csv", csv, REF_DATE);
        Set<String> ids = found.stream().map(ComplianceFinding::ruleId).collect(Collectors.toSet());
        assertTrue(ids.contains("DORA-02"));
        assertEquals(1, found.stream().filter(f -> f.ruleId().equals("DORA-01")).count());
    }

    @Test
    void detectsDoraIncidentTimelinesTlptExitStrategyAndDrDrill() {
        String yml = "provider_lei: \"529900T8BM49AURSDO00\"\n"
                + "initial_notification_hours: 12\n"
                + "intermediate_report_hours: 96\n"
                + "final_report_days: 45\n"
                + "tlpt_enabled: false\n"
                + "last_tlpt_date: \"2024-01-01\"\n"
                + "exit_strategy: missing\n"
                + "single_vendor_lock_in: true\n"
                + "dr_drill_enabled: false\n"
                + "last_dr_drill_date: \"2024-06-01\"\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("dora_policy.yaml", yml, REF_DATE);
        Set<String> ids = found.stream().map(ComplianceFinding::ruleId).collect(Collectors.toSet());
        assertTrue(ids.containsAll(Set.of("DORA-01", "DORA-03", "DORA-04", "DORA-05", "DORA-06")));
    }

    @Test
    void hardenedCompliantConfigsProduceZeroFindings() {
        String cleanYaml = "audit_logging: true\naudit_retention_days: 730\nearly_warning_hours: 12\n"
                + "backups_enabled: true\nrto_hours: 4\nimage: ghcr.io/acme/svc@sha256:abcdef0123456789\n"
                + "verify_signature: true\ntls_version: TLSv1.3\nrejectUnauthorized: true\ncipher: AES-256-GCM\n"
                + "mfa_required: true\nprovider_lei: \"529900T8BM49AURSDO55\"\ninitial_notification_hours: 4\n"
                + "intermediate_report_hours: 48\nfinal_report_days: 21\ntltp_enabled: true\n"
                + "last_tlpt_date: \"2026-10-01\"\nexit_strategy: tested-180d\ndr_drill_enabled: true\n"
                + "last_dr_drill_date: \"2026-11-15\"\n";
        assertTrue(Nis2DoraAnalyzer.analyze("config.yaml", cleanYaml, REF_DATE).isEmpty());

        String cleanDf = "FROM eclipse-temurin:21-jre-alpine@sha256:abcdef0123456789\nUSER 10001:10001\nCOPY app.jar /app/app.jar\n";
        assertTrue(Nis2DoraAnalyzer.analyze("Dockerfile", cleanDf, REF_DATE).isEmpty());

        String cleanCsv = "vendor_name,ict_service,lei,critical_function,substitutability,exit_strategy,data_residency,audit_rights\n"
                + "Acme EU,Core API,529900T8BM49AURSDO55,Payments,COMPLEX,TESTED,EU,YES\n";
        assertTrue(Nis2DoraAnalyzer.analyze("dora_roi.csv", cleanCsv, REF_DATE).isEmpty());
    }

    @Test
    void inlineGlobalAndTargetedRuleSuppressionsWork() {
        String globalSup = "rejectUnauthorized: false // nis2-dora-ignore\n";
        assertTrue(Nis2DoraAnalyzer.analyze("client.ts", globalSup, REF_DATE).isEmpty());

        String targeted = "tls_version: TLSv1.0 # nis2-dora-ignore: NIS2-05\nmfa_required: false # nis2-dora-ignore: NIS2-05\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("app.yml", targeted, REF_DATE);
        assertEquals(1, found.size());
        assertEquals("NIS2-06", found.get(0).ruleId());
    }

    @Test
    void fileFilterSkipsVendorLockfilesBinariesAndOversizedFiles() {
        assertFalse(Nis2DoraAnalyzer.isScannable("/proj/node_modules/pkg/config.yml", 100, false));
        assertFalse(Nis2DoraAnalyzer.isScannable("/proj/package-lock.json", 100, false));
        assertFalse(Nis2DoraAnalyzer.isScannable("/proj/.nis2-dora-evidence/nis2-dora-findings.csv", 100, false));
        assertFalse(Nis2DoraAnalyzer.isScannable("/proj/app.yaml", 100, true));
        assertFalse(Nis2DoraAnalyzer.isScannable("/proj/app.yaml", Nis2DoraAnalyzer.MAX_FILE_BYTES + 1, false));
        assertTrue(Nis2DoraAnalyzer.isScannable("/proj/Dockerfile", 100, false));
        assertTrue(Nis2DoraAnalyzer.isScannable("/proj/.well-known/security.txt", 100, false));
        assertTrue(Nis2DoraAnalyzer.isScannable("/proj/nginx.conf", 100, false));
    }

    @Test
    void handlesNullAndBlankInputsSafely() {
        assertTrue(Nis2DoraAnalyzer.analyze(null, "tls_version: TLSv1.0").isEmpty());
        assertTrue(Nis2DoraAnalyzer.analyze("a.yml", "").isEmpty());
        assertTrue(Nis2DoraAnalyzer.analyze("a.yml", "   \n\t  ").isEmpty());
    }
}
