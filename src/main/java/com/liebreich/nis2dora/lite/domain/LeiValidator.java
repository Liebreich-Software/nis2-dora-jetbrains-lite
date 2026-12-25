package com.liebreich.nis2dora.lite.domain;

import java.math.BigInteger;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Pure Java 21 ISO 17442 Legal Entity Identifier (LEI) validator using ISO/IEC 7064 Mod 97-10.
 * Zero network calls, deterministic mathematical check-digit verification.
 */
public final class LeiValidator {

    private static final BigInteger NINETY_SEVEN = BigInteger.valueOf(97);
    private static final BigInteger NINETY_EIGHT = BigInteger.valueOf(98);
    private static final Pattern LEI_FORMAT = Pattern.compile("^[0-9A-Z]{18}[0-9]{2}$");
    private static final Pattern BASE18_FORMAT = Pattern.compile("^[0-9A-Z]{18}$");

    private LeiValidator() {
    }

    public record Result(boolean valid, String normalized, String reason) {
    }

    public static String computeCheckDigits(String base18) {
        if (base18 == null) {
            throw new IllegalArgumentException("LEI base18 cannot be null");
        }
        String norm = base18.trim().toUpperCase(Locale.ROOT);
        if (!BASE18_FORMAT.matcher(norm).matches()) {
            throw new IllegalArgumentException("LEI base must be exactly 18 [0-9A-Z] characters");
        }
        String digits = toDigits(norm) + "00";
        int check = NINETY_EIGHT.subtract(new BigInteger(digits).mod(NINETY_SEVEN)).intValue();
        return String.format(Locale.ROOT, "%02d", check);
    }

    public static Result validate(String raw) {
        if (raw == null) {
            return new Result(false, "", "LEI is empty.");
        }
        String norm = raw.trim().toUpperCase(Locale.ROOT);
        if (norm.isEmpty()) {
            return new Result(false, "", "LEI is empty.");
        }
        if (norm.length() != 20) {
            return new Result(false, norm, "ISO 17442 LEI must be exactly 20 characters (got " + norm.length() + ").");
        }
        if (!LEI_FORMAT.matcher(norm).matches()) {
            return new Result(false, norm, "ISO 17442 LEI must be 18 [0-9A-Z] chars followed by 2 check digits.");
        }
        int cd = Integer.parseInt(norm.substring(18, 20));
        if (cd < 2 || cd > 98) {
            return new Result(false, norm, "ISO 17442 LEI check digits must be between 02 and 98.");
        }
        String digits = toDigits(norm);
        if (!BigInteger.ONE.equals(new BigInteger(digits).mod(NINETY_SEVEN))) {
            String expected = computeCheckDigits(norm.substring(0, 18));
            return new Result(false, norm, "ISO 17442 Mod 97-10 checksum failed (got " + norm.substring(18, 20) + ", expected " + expected + ").");
        }
        return new Result(true, norm, "");
    }

    private static String toDigits(String s) {
        StringBuilder sb = new StringBuilder(s.length() * 2);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= '0' && c <= '9') {
                sb.append(c);
            } else if (c >= 'A' && c <= 'Z') {
                sb.append(c - 'A' + 10);
            } else {
                throw new IllegalArgumentException("Unsupported LEI char: " + c);
            }
        }
        return sb.toString();
    }
}
