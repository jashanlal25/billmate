package com.billmate.nativeapp;

import static org.junit.Assert.*;
import org.junit.Test;

public class TehseenOfferCaptureTest {
    @Test public void allowsOnlyHttpsTehseenOfferPages() {
        assertTrue(TehseenOfferCapture.isAllowedUrl(
            "https://tehseentraders.com/offer-upload/index.php?open=u-example"));
        assertTrue(TehseenOfferCapture.isAllowedUrl(
            "https://www.tehseentraders.com/offer-upload/index.php?qty_frame=1"));
        assertFalse(TehseenOfferCapture.isAllowedUrl(
            "http://tehseentraders.com/offer-upload/index.php?open=x"));
        assertFalse(TehseenOfferCapture.isAllowedUrl(
            "https://tehseentraders.com.evil.example/offer-upload/index.php?open=x"));
        assertFalse(TehseenOfferCapture.isAllowedUrl(
            "https://tehseentraders.com@evil.example/offer-upload/index.php?open=x"));
        assertFalse(TehseenOfferCapture.isAllowedUrl(
            "https://tehseentraders.com:444/offer-upload/index.php?open=x"));
        assertFalse(TehseenOfferCapture.isAllowedUrl(
            "https://tehseentraders.com/other/index.php?open=x"));
    }

    @Test public void extractorLooksForOfferRowsAndTheOfferListLink() {
        assertTrue(TehseenOfferCapture.INSPECT_SCRIPT.contains("tr.item"));
        assertTrue(TehseenOfferCapture.INSPECT_SCRIPT.contains("OfferList"));
        assertTrue(TehseenOfferCapture.INSPECT_SCRIPT.contains("contentDocument"));
    }
}
