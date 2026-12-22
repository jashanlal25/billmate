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
