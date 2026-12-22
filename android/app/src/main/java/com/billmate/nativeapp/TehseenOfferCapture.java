package com.billmate.nativeapp;

import java.net.URI;
import java.util.Locale;

/** Restricted, read-only capture of the Tehseen OfferList inside a sandboxed WebView. */
final class TehseenOfferCapture {
    static final String INSPECT_SCRIPT = """
        (function () {
          function rowsIn(doc) {
            if (!doc || !doc.querySelectorAll) return 0;
            return Array.from(doc.querySelectorAll('tr.item')).filter(function (row) {
              var cells = row.querySelectorAll('td');
              return cells.length >= 6 && (cells[1].textContent || '').trim().length > 0;
            }).length;
          }
          var documents = [document];
          Array.from(document.querySelectorAll('iframe')).forEach(function (frame) {
            try { if (frame.contentDocument) documents.push(frame.contentDocument); } catch (_) {}
          });
          for (var i = 0; i < documents.length; i++) {
            var count = rowsIn(documents[i]);
            if (count > 0 && documents[i].documentElement) {
              return {html: documents[i].documentElement.outerHTML, count: count};
            }
          }
          var links = Array.from(document.querySelectorAll('a[href]'));
          var offerLink = links.find(function (link) {
            var label = ((link.innerText || link.textContent || '') + ' ' + (link.title || '')).trim();
            return /offer\\s*list/i.test(label) || /qty_frame=1/i.test(link.href);
          });
          if (offerLink) return {follow: offerLink.href};
          var frameLink = Array.from(document.querySelectorAll('iframe[src]'))
            .map(function (frame) { return frame.src; })
            .find(function (src) { return /offer-upload\\/index\\.php/i.test(src); });
          if (frameLink) return {follow: frameLink};
          return {retry: true};
        })();
        """;

    private TehseenOfferCapture() {}

    static boolean isAllowedUrl(String raw) {
        if (raw == null || raw.length() > 4096) return false;
        try {
            URI uri = new URI(raw);
            String host = uri.getHost();
            if (!"https".equalsIgnoreCase(uri.getScheme()) || host == null
                    || uri.getRawUserInfo() != null
                    || (uri.getPort() != -1 && uri.getPort() != 443)
                    || !"/offer-upload/index.php".equals(uri.getPath())) return false;
            host = host.toLowerCase(Locale.ROOT);
            return "tehseentraders.com".equals(host) || "www.tehseentraders.com".equals(host);
        } catch (Exception ignored) {
            return false;
        }
    }
}
