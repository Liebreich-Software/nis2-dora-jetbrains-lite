package com.liebreich.nis2dora.lite.domain;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;

/**
 * Deterministic CSV (OWASP formula-injection hardened) and Markdown SHA-256 audit evidence exporter.
 */
public final class EvidenceExporter {

    private EvidenceExporter() {
    }

    public static String toCsv(List<ComplianceFinding> findings) {
        StringBuilder sb = new StringBuilder();
        sb.append("rule_id,regulation,article,severity,file,line,message,remediation\n");
        for (ComplianceFinding f : findings) {
            sb.append(csvCell(f.ruleId())).append(',')
              .append(csvCell(f.regulation())).append(',')
              .append(csvCell(f.article())).append(',')
              .append(csvCell(f.severity().name())).append(',')
              .append(csvCell(f.filePath())).append(',')
              .append(f.line()).append(',')
              .append(csvCell(f.message())).append(',')
              .append(csvCell(f.remediation())).append('\n');
        }
        return sb.toString();
    }

    public static String toMarkdownWithSeal(List<ComplianceFinding> findings) {
        String csv = toCsv(findings);
        String seal = sha256Hex(csv);
        StringBuilder sb = new StringBuilder();
        sb.append("# NIS2 & DORA Compliance Guard Lite — Evidence Report\n\n");
        sb.append("- Findings: `").append(findings.size()).append("`\n");
        sb.append("- SHA-256 Seal (CSV): `").append(seal).append("`\n");
        sb.append("- Engine: Liebreich NIS2 & DORA Compliance Guard Lite (Free · 100% offline / zero egress)\n\n");
        sb.append("| Rule | Reg | Article | Severity | File:Line | Message |\n");
        sb.append("|---|---|---|---|---|---|\n");
        for (ComplianceFinding f : findings) {
            sb.append("| ").append(mdEscape(f.ruleId()))
              .append(" | ").append(mdEscape(f.regulation()))
              .append(" | ").append(mdEscape(f.article()))
              .append(" | ").append(f.severity().name())
              .append(" | `").append(mdEscape(f.filePath())).append(':').append(f.line()).append("`")
              .append(" | ").append(mdEscape(f.message()))
              .append(" |\n");
        }
        return sb.toString();
    }

    public static String csvCell(String raw) {
        String s = raw == null ? "" : raw;
        if (!s.isEmpty()) {
            char first = s.charAt(0);
            if (first == '=' || first == '+' || first == '-' || first == '@' || first == '\t' || first == '\r') {
                s = "'" + s;
            }
        }
        return "\"" + s.replace("\"", "\"\"") + "\"";
    }

    public static String sha256Hex(String text) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static String escapeHtml(String raw) {
        if (raw == null) {
            return "";
        }
        return raw.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;");
    }

    private static String mdEscape(String s) {
        return s == null ? "" : s.replace("|", "\\|").replace("\n", " ").replace("\r", "");
    }
}
