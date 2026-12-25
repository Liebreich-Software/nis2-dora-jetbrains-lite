package com.liebreich.nis2dora.lite;

import com.liebreich.nis2dora.lite.domain.LeiValidator;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LeiValidatorTest {

    @Test
    void computesExpectedCheckDigitsForKnownGleifBase() {
        assertEquals("55", LeiValidator.computeCheckDigits("529900T8BM49AURSDO"));
    }

    @Test
    void acceptsValidTwentyCharLei() {
        LeiValidator.Result r = LeiValidator.validate("529900T8BM49AURSDO55");
        assertTrue(r.valid());
        assertEquals("529900T8BM49AURSDO55", r.normalized());
    }

    @Test
    void normalizesLowercaseAndWhitespaceBeforeValidation() {
        LeiValidator.Result r = LeiValidator.validate("  529900t8bm49aursdo55  ");
        assertTrue(r.valid());
        assertEquals("529900T8BM49AURSDO55", r.normalized());
    }

    @Test
    void rejectsWrongCheckDigitAndReportsExpected() {
        LeiValidator.Result r = LeiValidator.validate("529900T8BM49AURSDO54");
        assertFalse(r.valid());
        assertTrue(r.reason().contains("expected 55"));
    }

    @Test
    void rejectsZeroCheckDigits() {
        LeiValidator.Result r = LeiValidator.validate("529900T8BM49AURSDO00");
        assertFalse(r.valid());
        assertTrue(r.reason().contains("between 02 and 98"));
    }

    @Test
    void rejectsNinetyNineCheckDigits() {
        LeiValidator.Result r = LeiValidator.validate("529900T8BM49AURSDO99");
        assertFalse(r.valid());
        assertTrue(r.reason().contains("between 02 and 98"));
    }

    @Test
    void rejectsTooShortLei() {
        LeiValidator.Result r = LeiValidator.validate("529900T8BM49");
        assertFalse(r.valid());
        assertTrue(r.reason().contains("exactly 20"));
    }

    @Test
    void rejectsIllegalCharacters() {
        LeiValidator.Result r = LeiValidator.validate("529900T8BM49AURSD-55");
        assertFalse(r.valid());
    }

    @Test
    void rejectsNullAndEmptyLei() {
        assertFalse(LeiValidator.validate(null).valid());
        assertFalse(LeiValidator.validate("   ").valid());
    }

    @Test
    void computeCheckDigitsRejectsMalformedBase() {
        assertThrows(IllegalArgumentException.class, () -> LeiValidator.computeCheckDigits(null));
        assertThrows(IllegalArgumentException.class, () -> LeiValidator.computeCheckDigits("SHORT"));
    }
}
