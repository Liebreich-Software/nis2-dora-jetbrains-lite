package com.liebreich.nis2dora.lite;

import com.liebreich.nis2dora.lite.domain.ComplianceFinding;
import com.liebreich.nis2dora.lite.domain.EvidenceExporter;
import com.liebreich.nis2dora.lite.domain.Severity;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EvidenceExporterTest {

    @Test
    void neutralizesEqualsAndPlusFormulaInjection() {
        ComplianceFinding f = new ComplianceFinding("NIS2-05", "NIS2", "Art. 21(2)(h)", Severity.CRITICAL,
                "=cmd|'/C calc'!A0", 3, 0, 10, "+HYPERLINK(\"http://x\")", "Fix TLS", List.of());
        String csv = EvidenceExporter.toCsv(List.of(f));
        assertTrue(csv.contains("\"'=cmd"));
        assertTrue(csv.contains("\"'+HYPERLINK"));
    }

    @Test
    void neutralizesMinusAtTabAndCrFormulaPrefixes() {
        assertEquals("\"'-1+1\"", EvidenceExporter.csvCell("-1+1"));
        assertEquals("\"'@SUM(A1)\"", EvidenceExporter.csvCell("@SUM(A1)"));
        assertEquals("\"'\tcmd\"", EvidenceExporter.csvCell("\tcmd"));
        assertEquals("\"'\rcmd\"", EvidenceExporter.csvCell("\rcmd"));
    }

    @Test
    void escapesEmbeddedDoubleQuotesPerRfc4180() {
        assertEquals("\"say \"\"hi\"\"\"", EvidenceExporter.csvCell("say \"hi\""));
    }

    @Test
    void computesDeterministicSixtyFourCharSha256Hex() {
        String h1 = EvidenceExporter.sha256Hex("hello");
        String h2 = EvidenceExporter.sha256Hex("hello");
        assertEquals(64, h1.length());
        assertEquals(h1, h2);
        assertEquals("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", h1);
    }

    @Test
    void markdownReportIncludesSha256SealAndEscapesPipes() {
        ComplianceFinding f = new ComplianceFinding("NIS2-10", "NIS2", "Art. 21(2)(j)", Severity.HIGH,
                "k8s/a|b.yaml", 7, 0, 10, "msg | pipe", "fix", List.of());
        String md = EvidenceExporter.toMarkdownWithSeal(List.of(f));
        assertTrue(md.contains("SHA-256 Seal (CSV):"));
        assertTrue(md.contains("msg \\| pipe"));
        assertFalse(md.contains("fixpaket-48h.html"));
    }

    @Test
    void emptyFindingsExportStillHasHeaderAndValidSeal() {
        String csv = EvidenceExporter.toCsv(List.of());
        assertTrue(csv.startsWith("rule_id,regulation,article,severity,file,line,message,remediation"));
        String md = EvidenceExporter.toMarkdownWithSeal(List.of());
        assertTrue(md.contains("- Findings: `0`"));
        assertTrue(md.contains(EvidenceExporter.sha256Hex(csv)));
    }

    @Test
    void escapesHtmlEntitiesSafely() {
        assertEquals("&lt;script&gt;&amp;&quot;", EvidenceExporter.escapeHtml("<script>&\""));
        assertEquals("", EvidenceExporter.escapeHtml(null));
    }

    @Test
    void severityPreCommitBlockerClassifiesCriticalAndHighOnly() {
        assertTrue(Severity.CRITICAL.isPreCommitBlocker());
        assertTrue(Severity.HIGH.isPreCommitBlocker());
        assertFalse(Severity.MEDIUM.isPreCommitBlocker());
        assertFalse(Severity.LOW.isPreCommitBlocker());
    }
}
