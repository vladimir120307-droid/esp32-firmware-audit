const $ = (id) => document.getElementById(id);
const KINDS = { html: ['Report', 'text/html'], json: ['JSON', 'application/json'], sarif: ['SARIF', 'application/json'], 'cdx.json': ['Parts list', 'application/json'] };
const DRIVER = `
from esp32_audit import report
from esp32_audit.checks import audit
from esp32_audit.flash import read
from esp32_audit.fuses import Fuses

def run(data, name, fuses):
    try:
        fw = read(data.to_bytes(), name)
        results = audit(fw, Fuses.read(fuses) if fuses else None)
        return ["", report.page(fw, results), report.as_json(fw, results), report.sarif(fw, results), report.sbom(fw, results)]
    except ValueError as e:
        return [str(e)]
`;

// The report grows to its full length, so the page has one scrollbar.
$('report').addEventListener('load', () => {
  const inside = $('report').contentDocument;
  if (!inside?.querySelector('main')) return;
  for (const link of inside.links) if (link.host) link.target = '_blank';
  const fit = () => ($('report').style.height = `${inside.documentElement.offsetHeight + 40}px`);
  new ResizeObserver(fit).observe(inside.querySelector('main'));
  fit();
});

function offer(name, urls) {
  $('save').replaceChildren(
    ...Object.entries(KINDS).map(([kind, [label]]) =>
      Object.assign(document.createElement('a'), { textContent: label, href: urls[kind], download: `${name}.${kind}`, title: `Save ${name}.${kind}` }),
    ),
  );
}

function example(name) {
  for (const b of $('examples').children) b.setAttribute('aria-pressed', b.dataset.name === name);
  $('what').textContent = 'An example:';
  $('report').removeAttribute('srcdoc');
  $('report').src = `${name}.html`;
  offer(name, Object.fromEntries(Object.keys(KINDS).map((k) => [k, `${name}.${k}`])));
}

let python;
async function start() {
  const { loadPyodide } = await import('./pyodide/pyodide.mjs');
  const py = await loadPyodide();
  py.unpackArchive(await (await fetch('esp32_audit.zip')).arrayBuffer(), 'zip');
  py.runPython(DRIVER);
  return py.globals.get('run');
}

function say(text, bad = false) {
  $('say').textContent = text;
  $('say').classList.toggle('bad', bad);
}

let old = [];
async function look(files) {
  const fuses = files.find((f) => /\.(json|txt)$/i.test(f.name));
  const firmware = files.find((f) => f !== fuses);
  if (!firmware) return say(fuses ? 'That is a text file. Add the firmware, a .bin.' : '', true);
  try {
    if (!python) say('Getting Python ready. That is 12 MB, and only the first time.');
    python ??= start().catch((e) => ((python = null), Promise.reject(e)));
    const run = await python;
    say(`Reading ${firmware.name}`);
    await new Promise((r) => setTimeout(r, 30)); // lets the line above appear
    const [bad, ...texts] = run(new Uint8Array(await firmware.arrayBuffer()), firmware.name, fuses ? await fuses.text() : null).toJs();
    if (bad) return say(`${firmware.name}: ${bad}.`, true);
    for (const b of $('examples').children) b.setAttribute('aria-pressed', false);
    $('what').textContent = 'Or an example:';
    $('report').srcdoc = texts[0];
    old.forEach(URL.revokeObjectURL);
    old = texts.map((t, n) => URL.createObjectURL(new Blob([t], { type: Object.values(KINDS)[n][1] })));
    offer(firmware.name.replace(/\.(bin|gz)$/gi, ''), Object.fromEntries(Object.keys(KINDS).map((k, n) => [k, old[n]])));
    say(`This is ${firmware.name}.`);
  } catch (e) {
    say(`That didn't work: ${e.message ?? e}`, true);
  }
}

$('examples').addEventListener('click', (e) => e.target.dataset.name && (say(''), example(e.target.dataset.name)));
$('files').addEventListener('change', (e) => (look([...e.target.files]), (e.target.value = '')));
for (const type of ['dragover', 'dragleave', 'drop'])
  addEventListener(type, (e) => {
    e.preventDefault();
    $('drop').classList.toggle('over', type === 'dragover');
    if (type === 'drop') look([...e.dataTransfer.files]);
  });
example('before');
