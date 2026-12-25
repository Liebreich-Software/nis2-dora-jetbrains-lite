package com.liebreich.nis2dora.lite.domain;

import java.util.List;

public record ComplianceFinding(
        String ruleId,
        String regulation,
        String article,
        Severity severity,
        String filePath,
        int line,
        int startOffset,
        int endOffset,
        String message,
        String remediation,
        List<QuickFixPatch> quickFixes
) {
    public ComplianceFinding {
        quickFixes = quickFixes == null ? List.of() : List.copyOf(quickFixes);
    }
}
