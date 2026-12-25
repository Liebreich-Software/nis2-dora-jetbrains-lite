package com.liebreich.nis2dora.lite.domain;

/**
 * Deterministic, exact-slice source replacement patch for 1-click Alt+Enter remediation.
 */
public record QuickFixPatch(
        String description,
        int startOffset,
        int endOffset,
        String expectedSlice,
        String replacement
) {
    public String applyTo(String source) {
        if (source == null || startOffset < 0 || endOffset > source.length() || startOffset > endOffset) {
            return source;
        }
        String actual = source.substring(startOffset, endOffset);
        if (!actual.equals(expectedSlice)) {
            return source;
        }
        return source.substring(0, startOffset) + replacement + source.substring(endOffset);
    }
}
