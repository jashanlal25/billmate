const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const source = fs.readFileSync('frontend/static/js/tehseen-native-import.js', 'utf8');

function makeContext(bridge) {
  const window = {};
  if (bridge) window.BillMateNativeTehseen = bridge;
  const context = {window, URL, Map, Promise, Date, setTimeout, clearTimeout};
  vm.runInNewContext(source, context);
  return window;
}

test('recognizes only the Tehseen offer-upload URL', () => {
  const api = makeContext(null).BillMateTehseenImport;
  assert.equal(api.isTehseenUrl('https://tehseentraders.com/offer-upload/index.php?open=abc'), true);
  assert.equal(api.isTehseenUrl('https://www.tehseentraders.com/offer-upload/index.php?open=abc'), true);
  assert.equal(api.isTehseenUrl('https://tehseentraders.com.evil.test/offer-upload/index.php?open=abc'), false);
  assert.equal(api.isTehseenUrl('https://tehseentraders.com/other/path'), false);
});

test('returns HTML and row count from the native capture bridge', async () => {
  let request;
  const bridge = {
    postMessage(raw) {
      request = JSON.parse(raw);
      queueMicrotask(() => bridge.onmessage({data: JSON.stringify({
        id: request.id, html: '<table><tr class="item"></tr></table>', count: 286
      })}));
    }
  };
  const api = makeContext(bridge).BillMateTehseenImport;
  const captured = await api.capture('https://tehseentraders.com/offer-upload/index.php?open=abc');
  assert.equal(request.action, 'capture');
  assert.equal(request.url, 'https://tehseentraders.com/offer-upload/index.php?open=abc');
  assert.equal(captured.count, 286);
  assert.match(captured.html, /tr class="item"/);
});

test('rejects insecure Tehseen links and reports when the native bridge is missing', async () => {
  const api = makeContext(null).BillMateTehseenImport;
  await assert.rejects(
    api.capture('http://tehseentraders.com/offer-upload/index.php?open=abc'),
    /secure Tehseen/
  );
  await assert.rejects(
    api.capture('https://tehseentraders.com/offer-upload/index.php?open=abc'),
    /BillMate Android app to version 1.16/
  );
});


test('matches Pak Medicine House when Tehseen appends its list identifier to the slug', () => {
  const api = makeContext(null).BillMateTehseenImport;
  const url = 'https://tehseentraders.com/offer-upload/index.php?open=u-a22c551ddd9dd101-pakmedicinehouse000001c1';
  assert.deepEqual(
    Array.from(api.matchSuppliersFromLink(['S.K.R Medicos', 'Pak Medicine House', 'Other Supplier'], url)),
    ['Pak Medicine House']
  );
});

test('matches S.K.R Medicos from its Tehseen URL slug', () => {
  const api = makeContext(null).BillMateTehseenImport;
  const url = 'https://tehseentraders.com/offer-upload/index.php?open=u-dcee47f26c576138-skrmedicos-cash-22';
  assert.deepEqual(Array.from(api.matchSuppliersFromLink(['S.K.R Medicos', 'Pak Medicine House'], url)), ['S.K.R Medicos']);
});
