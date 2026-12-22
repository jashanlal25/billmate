const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(
  path.join(__dirname, '..', 'frontend', 'static', 'js', 'tehseen-browser-import.js'),
  'utf8'
);

test('Tehseen browser helper creates a self-contained bookmarklet for the live offer table', () => {
  const sandbox = { window: {}, module: { exports: {} } };
  vm.runInNewContext(source, sandbox, { filename: 'tehseen-browser-import.js' });

  const bookmarklet = sandbox.module.exports.createBookmarklet();
  assert.ok(bookmarklet.startsWith('javascript:'));

  const script = bookmarklet.slice('javascript:'.length);
  assert.doesNotThrow(() => new Function(script));
  assert.match(script, /querySelector\('#myTable'\)/);
  assert.match(script, /querySelectorAll\('tr\.item'\)/);
  assert.match(script, /new File\(/);
  assert.match(script, /navigator\.share/);
  assert.match(script, /TEHSEEN_OFFER_/);
  assert.match(script, /createObjectURL/);
  assert.doesNotMatch(script, /fetch\s*\(/);
});


test('bookmarklet exports Tehseen CASH rows in production-compatible seven-cell HTML', () => {
  const sandbox = { window: {}, module: { exports: {} } };
  vm.runInNewContext(source, sandbox, { filename: 'tehseen-browser-import.js' });
  const script = sandbox.module.exports.createBookmarklet().slice('javascript:'.length);

  const cell = value => ({
    tagName: 'TD',
    innerText: value,
    textContent: value,
    querySelector: () => null
  });
  const row = {
    children: [
      cell('F575'), cell('BRUFEN DS SYP'), cell(''),
      cell('3.00%'), cell(''), cell('100.37')
    ]
  };
  const listBody = { querySelectorAll: selector => selector === 'tr.item' ? [row] : [] };
  let exportedFile = null;
  const document = {
    body: { innerText: 'S.K.R MEDICOS\\nList No: 000682', appendChild() {} },
    querySelector: selector => selector === '#myTable' ? listBody : null,
    querySelectorAll: () => [],
    createElement: () => ({ click() {}, remove() {} })
  };
  class FakeFile {
    constructor(parts, name, options) {
      this.parts = parts;
      this.name = name;
      this.type = options.type;
    }
  }
  const URLApi = {
    createObjectURL: file => { exportedFile = file; return 'blob:test'; },
    revokeObjectURL() {}
  };

  new Function('document', 'window', 'navigator', 'File', 'URL', 'setTimeout', script)(
    document, { alert() {} }, {}, FakeFile, URLApi, () => {}
  );

  assert.ok(exportedFile);
  assert.equal(exportedFile.name, 'TEHSEEN_OFFER_000682.HTM');
  const html = exportedFile.parts.join('');
  assert.match(html, /id="myTable"/);
  assert.match(html, /class="item"/);
  assert.match(html, /F575/);
  assert.match(html, /BRUFEN DS SYP/);
  assert.match(html, /3\\.00%/);
  assert.match(html, /100\\.37/);
  assert.doesNotMatch(html, /<input|<script|onerror=/i);
  assert.equal((html.match(/<td>/g) || []).length, 7);
  assert.match(html, /<td>0<\\/td><\\/tr>/);
});
