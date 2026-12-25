package com.liebreich.nis2dora.lite.domain;

public enum Severity {
    CRITICAL,
    HIGH,
    MEDIUM,
    LOW;

    public boolean isPreCommitBlocker() {
        return this == CRITICAL || this == HIGH;
    }
}
