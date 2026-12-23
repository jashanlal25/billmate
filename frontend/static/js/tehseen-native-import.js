(function () {
  const bridge = window.BillMateNativeTehseen;
  const pending = new Map();
  let sequence = 0;

  if (bridge && typeof bridge.postMessage === 'function') {
    bridge.onmessage = event => {
      let response;
      try { response = JSON.parse(event.data); } catch (_) { return; }
      const request = pending.get(response.id);
      if (!request) return;
      clearTimeout(request.timer);
      pending.delete(response.id);
      if (response.error) request.reject(new Error(response.error));
      else if (typeof response.html === 'string' && Number(response.count) > 0) {
        request.resolve({html: response.html, count: Number(response.count)});
      } else request.reject(new Error('Tehseen returned an empty offer list.'));
    };
  }

  function isTehseenUrl(raw) {
    try {
      const url = new URL(raw);
      return ['tehseentraders.com', 'www.tehseentraders.com'].includes(url.hostname.toLowerCase())
        && url.pathname === '/offer-upload/index.php';
    } catch (_) { return false; }
  }

  function capture(raw) {
    let url;
    try { url = new URL(raw); } catch (_) {
      return Promise.reject(new Error('Enter a valid Tehseen offer link.'));
    }
    if (!isTehseenUrl(raw) || url.protocol !== 'https:' || url.username || url.password
        || (url.port && url.port !== '443')) {
      return Promise.reject(new Error('Use the secure Tehseen offer-upload link.'));
    }
    if (!bridge || typeof bridge.postMessage !== 'function') {
      return Promise.reject(new Error('Update the BillMate Android app to version 1.16 to import Tehseen links directly.'));
    }

    return new Promise((resolve, reject) => {
      const id = 'tehseen-' + Date.now() + '-' + (++sequence);
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error('Tehseen did not return the offer list. Check that the link opens its medicine table in Chrome.'));
      }, 45000);
      pending.set(id, {resolve, reject, timer});
      try {
        bridge.postMessage(JSON.stringify({action: 'capture', id, url: url.href}));
      } catch (_) {
        clearTimeout(timer);
        pending.delete(id);
        reject(new Error('BillMate could not start the Tehseen capture. Close and reopen the app, then retry.'));
      }
    });
  }


  function matchSuppliersFromLink(supplierNames, raw) {
    const normalize = value => String(value || '').normalize('NFKC').toLocaleLowerCase()
      .replace(/&amp;/g, '&').replace(/[^a-z0-9]+/g, '');
    try {
      const openToken = new URL(raw).searchParams.get('open') || '';
      return [...new Set(supplierNames.filter(name => {
        const key = normalize(name);
        if (!key) return false;
        return openToken.split('-').some(segment => {
          const slug = normalize(segment);
          if (slug === key) return true;
          const suffix = slug.slice(key.length);
          return slug.startsWith(key) && suffix.length > 0 && suffix[0] >= '0' && suffix[0] <= '9';
        });
      }))];
    } catch (_) { return []; }
  }

  window.BillMateTehseenImport = {isTehseenUrl, capture, matchSuppliersFromLink};
})();
