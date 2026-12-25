package com.liebreich.nis2dora.lite;

import com.liebreich.nis2dora.lite.domain.ComplianceFinding;
import com.liebreich.nis2dora.lite.domain.Nis2DoraAnalyzer;
import com.liebreich.nis2dora.lite.domain.QuickFixPatch;
import org.junit.jupiter.api.Test;

import java.time.LocalDate;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class QuickFixPatchTest {

    private static final LocalDate REF_DATE = LocalDate.of(2026, 12, 25);

    @Test
    void upgradesWeakTlsToTls13AndClearsFinding() {
        String src = "tls_version: TLSv1.0\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("tls.yaml", src, REF_DATE);
        assertFalse(found.get(0).quickFixes().isEmpty());
        String patched = found.get(0).quickFixes().get(0).applyTo(src);
        assertEquals("tls_version: TLSv1.3\n", patched);
        assertTrue(Nis2DoraAnalyzer.analyze("tls.yaml", patched, REF_DATE).isEmpty());
    }

    @Test
    void enablesRejectUnauthorizedAndClearsFinding() {
        String src = "rejectUnauthorized: false\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("http.ts", src, REF_DATE);
        String patched = found.get(0).quickFixes().get(0).applyTo(src);
        assertEquals("rejectUnauthorized: true\n", patched);
        assertTrue(Nis2DoraAnalyzer.analyze("http.ts", patched, REF_DATE).isEmpty());
    }

    @Test
    void enablesAuditLoggingAndClearsFinding() {
        String src = "audit_logging: false\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("app.yml", src, REF_DATE);
        String patched = found.get(0).quickFixes().get(0).applyTo(src);
        assertEquals("audit_logging: true\n", patched);
        assertTrue(Nis2DoraAnalyzer.analyze("app.yml", patched, REF_DATE).isEmpty());
    }

    @Test
    void enablesBackupsAndClearsFinding() {
        String src = "backups_enabled: false\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("dr.yml", src, REF_DATE);
        String patched = found.get(0).quickFixes().get(0).applyTo(src);
        assertEquals("backups_enabled: true\n", patched);
        assertTrue(Nis2DoraAnalyzer.analyze("dr.yml", patched, REF_DATE).isEmpty());
    }

    @Test
    void enforcesMfaAndClearsFinding() {
        String src = "mfa_required: false\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("auth.yml", src, REF_DATE);
        String patched = found.get(0).quickFixes().get(0).applyTo(src);
        assertEquals("mfa_required: true\n", patched);
        assertTrue(Nis2DoraAnalyzer.analyze("auth.yml", patched, REF_DATE).isEmpty());
    }

    @Test
    void disablesK8sPrivilegedAndEnablesRunAsNonRoot() {
        String src = "apiVersion: apps/v1\nkind: Deployment\n  privileged: true\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("deploy.yaml", src, REF_DATE);
        String patched = found.get(0).quickFixes().get(0).applyTo(src);
        assertTrue(patched.contains("privileged: false"));
        assertTrue(Nis2DoraAnalyzer.analyze("deploy.yaml", patched, REF_DATE).isEmpty());

        String src2 = "apiVersion: apps/v1\nkind: Deployment\n  runAsNonRoot: false\n";
        List<ComplianceFinding> found2 = Nis2DoraAnalyzer.analyze("deploy.yaml", src2, REF_DATE);
        String patched2 = found2.get(0).quickFixes().get(0).applyTo(src2);
        assertTrue(patched2.contains("runAsNonRoot: true"));
        assertTrue(Nis2DoraAnalyzer.analyze("deploy.yaml", patched2, REF_DATE).isEmpty());
    }

    @Test
    void handlesCrlfLineEndingsWithExactOffsets() {
        String src = "service: core\r\ntls_version: TLSv1.1\r\n";
        List<ComplianceFinding> found = Nis2DoraAnalyzer.analyze("tls.yaml", src, REF_DATE);
        String patched = found.get(0).quickFixes().get(0).applyTo(src);
        assertEquals("service: core\r\ntls_version: TLSv1.3\r\n", patched);
    }

    @Test
    void ignoresPatchWhenExpectedSliceDoesNotMatch() {
        QuickFixPatch p = new QuickFixPatch("test", 0, 4, "AAAA", "BBBB");
        assertEquals("ZZZZ", p.applyTo("ZZZZ"));
    }
}
