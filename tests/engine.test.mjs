import test from 'node:test';
import assert from 'node:assert/strict';
import {
  LIMITS, SKIP_REASONS, RULE_TEXT_EN, RULE_TEXT_RU, classifyPath,
  classifyFile, scanRepository, analyzeFiles, formatReport,
} from '../src/engine.mjs';

const file = (path, text, size) => ({ path, text, ...(size === undefined ? {} : { size }) });
const find = (report, rule) => report.findings.filter(f => f.ruleId === rule);
const codes = (report) => report.findings.map(f => f.ruleId);
const exportsOf = report => [JSON.stringify(report), formatReport(report, 'json'), formatReport(report, 'markdown')];
const fakeGitHub = () => 'gh' + 'p_' + 'AbC9dE4fGh7JKl0mnP2QrS5tUvWxYz68ABCD';
const fakePassword = () => ['F1ctional','!', 'Pass_42z'].join('');

test('public aliases are consistent and bounds are not mutable', () => {
  assert.equal(classifyFile, classifyPath);
  assert.equal(analyzeFiles, scanRepository);
  assert.ok(Object.isFrozen(LIMITS));
  assert.ok(Object.isFrozen(SKIP_REASONS));
});

test('rejects absolute, drive-qualified, UNC, traversal and empty path segments', () => {
  for (const p of ['/', '/etc/note.txt', '\\\\server\\docs\\notes.md', 'C:\\repo\\main.js',
    'c:source.py', '../README.md', 'x/../../a.js', './src/a.js', 'src//x.js',
    'src//', 'src/../file.js', ' src/a.js', 'src/trailing.js ']) {
    assert.equal(classifyPath(p).reason, 'invalid-path', JSON.stringify(p));
  }
});

test('rejects newline, NUL, bidi and invisible formatting in paths', () => {
  for (const p of ['x\na.js', 'a\0b.js', 'x\u202ejs.txt', 'x\u200b.js', 'a\u2028b.txt']) {
    assert.equal(classifyPath(p).reason, 'invalid-path');
  }
});

test('normalizes path separators and NFC, retains normal Unicode', () => {
  const x = classifyPath('документы\\Cafe\u0301.md');
  assert.deepEqual(x, { eligible: true, path: 'документы/Café.md', reason: null });
});

test('excluded trees match whole case-insensitive path segments', () => {
  for (const path of ['.git/config', 'a/.Git/config.js', 'node_modules/x/package.json',
    'vendor/z/a.php', '.venv/test.py', 'dist/index.js', 'target/target.rs',
    '.aws/config', '.ssh/config', '.gnupg/pubring', 'folder/.kube/config',
    '.docker/config.json', '.azure/settings.json', '.terraform/state.tfstate']) {
    assert.equal(classifyPath(path).reason, 'excluded');
  }
  assert.equal(classifyPath('my-vendor/a.py').eligible, true);
});

test('supported config, source, docs and manifest names are accepted', () => {
  for (const path of ['.env', '.npmrc', '.pypirc', '.env.example', 'README.ru.md',
    'LICENSE', 'Dockerfile.alpine', '.github/workflows/ci.yml', 'go.mod', 'pdm.lock',
    'src/x.tsx', 'src/template.html', 'src/key.pem', 'requirements-dev.txt']) {
    assert.equal(classifyPath(path, 42).eligible, true, path);
  }
  for (const path of ['image.png', 'movie.mp4', 'archive.zip', 'license.jpeg']) {
    assert.equal(classifyPath(path).reason, 'unsupported');
  }
});

test('rejects oversized, empty and invalid size before read', () => {
  assert.equal(classifyPath('x.js', LIMITS.maxFileBytes).eligible, true);
  assert.equal(classifyPath('x.js', LIMITS.maxFileBytes + 1).reason, 'oversized');
  assert.equal(classifyPath('x.js', 0).reason, 'empty');
  for (const size of [-1, Infinity, NaN, 1.1, '12']) {
    assert.equal(classifyPath('x.js', size).reason, 'unreadable');
  }
});

test('input types and export kinds fail with generic errors', () => {
  const marker = fakePassword();
  assert.throws(() => scanRepository(marker), /array of selected file records/);
  const r = scanRepository([]);
  assert.throws(() => formatReport({ ...r, extraneous: marker }), /original immutable/);
  assert.throws(() => formatReport(r, marker), /Unsupported report format/);
  for (const fn of [() => scanRepository(marker), () => formatReport({ marker }), () => formatReport(r, marker)]) {
    try { fn(); assert.fail('must throw'); }
    catch (e) { assert.ok(!e.message.includes(marker)); }
  }
});

test('invalid, binary, excluded and metadata-only records are not scanned', () => {
  const token = fakeGitHub();
  const r = scanRepository([
    null,
    file('fake.js', token, 800000),
    file('empty.js', ''),
    file('binary.txt', 'ok\0' + token),
    file('mojibake.py', '\ufffd'.repeat(12) + token),
    file('node_modules/.env', token),
    file('blank.md', undefined),
    { path: 'malicious.env', text: token, skipReason: 'unreadable' },
    { path: token, text: token, skipReason: token },
    { path: 'limit.js', skipReason: 'byte-limit' },
    { path: 'quota.js', skipReason: 'total-limit' },
  ]);
  assert.equal(r.summary.filesSeen, 11);
  assert.equal(r.summary.filesScanned, 0);
  assert.equal(r.summary.filesSkipped, 11);
  assert.equal(r.summary.findings, 0);
  assert.equal(r.skipped.unreadable, 3);
  assert.equal(r.skipped.oversized, 1);
  assert.equal(r.skipped.binary, 2);
  assert.equal(r.skipped.empty, 1);
  assert.equal(r.skipped.excluded, 1);
  assert.equal(r.skipped['invalid-text'], 1);
  assert.equal(r.skipped['byte-limit'], 1);
  assert.equal(r.skipped['total-limit'], 1);
  assert.ok(exportsOf(r).every(s => !s.includes(token)));
});

test('uses effective UTF-8 bytes even if input claims an artificially small size', () => {
  const r = scanRepository([file('a.js', '🔥'.repeat(LIMITS.maxFileBytes / 4 + 1), 1)]);
  assert.equal(r.skipped.oversized, 1);
  assert.equal(r.summary.bytesScanned, 0);
});

test('real UTF-8 byte budget counts a multilingual document', () => {
  const t = 'Привет, мир 🌎';
  const r = scanRepository([file('README.ru.md', t)]);
  assert.equal(r.summary.bytesScanned, Buffer.byteLength(t));
  assert.equal(r.signals.readme, true);
});

test('scanned duplicates are normalized before comparison', () => {
  const r = scanRepository([file('src\\Cafe\u0301.js', 'export const x = 1;'),
    file('src/Café.js', 'export const y = 2;')]);
  assert.equal(r.summary.filesScanned, 1);
  assert.equal(r.skipped.duplicate, 1);
});

test('provider token is found and source credential is absent from every export', () => {
  const token = fakeGitHub();
  const r = scanRepository([file('src/login.ts', 'const result = 1;\nexport const ACCESS_TOKEN = "' + token + '";\n')]);
  assert.equal(r.findings[0].ruleId, 'secret-github');
  assert.equal(r.findings[0].path, 'src/login.ts');
  assert.equal(r.findings[0].line, 2);
  assert.equal(r.findings[0].column, 30);
  assert.equal(find(r, 'secret-hardcoded').length, 0);
  for (const out of exportsOf(r)) {
    assert.ok(out.includes('REDACTED'));
    assert.ok(!out.includes(token));
    assert.ok(!out.includes('export const ACCESS_TOKEN'));
  }
});

test('provider recognition covers synthetic GitLab, AWS, Slack, Stripe, Google and model API values', () => {
  const values = [
    ['secret-gitlab', 'gl' + 'pat-' + 'AbCdE7gHkLmNpQrSTuVwX9'],
    ['secret-aws-id', 'AK' + 'IA' + 'Z5U8SUOPDG67CQ39'],
    ['secret-slack', 'xo' + 'xb-' + '42' + '-8' + '-AF3test4DO9Rkh7z'],
    ['secret-stripe', 'sk' + '_live_' + 'FjTad0x6E742mOtcDnD8'],
    ['secret-google', 'AI' + 'za' + 'azYXYc053PLv26HnMvbWQGPKuoL-pOKvTrC'],
    ['secret-ai-provider', 'sk-' + 'proj-' + 'qQwErTyUiOpASdFgHjKlZxCvBnM1234'],
  ];
  const r = scanRepository([file('config.ts', values.map(([_, v], i) => 'const item' + i + " = '" + v + "';").join('\n'))]);
  for (const [type, value] of values) {
    assert.equal(find(r, type).length, 1, type);
    assert.ok(exportsOf(r).every(s => !s.includes(value)));
  }
});

test('reports separate generic assignments and preserves safe line numbers', () => {
  const a = fakePassword();
  const b = 'H9c_45z' + '-synthetic-' + 'p2xy';
  const r = scanRepository([
    file('.env', 'UNRELATED_VAR=taken\nDB_PASSWORD="' + a + '"\napiKey: \'' + b + '\'\n'),
  ]);
  const found = find(r, 'secret-hardcoded');
  assert.equal(found.length, 2);
  assert.deepEqual(found.map(f => f.line), [2, 3]);
  assert.ok(exportsOf(r).every(s => !s.includes(a) && !s.includes(b)));
});

test('known placeholders and environment references are not treated as secrets', () => {
  const exampleId = 'AK' + 'IA' + 'IOSFODNN7EXAMPLE';
  const r = scanRepository([file('.env.example', [
    'MY_API_KEY=replace-me', 'PASSWORD=changeme', 'API_KEY=your_api_key_here',
    'AWS_ACCESS_KEY_ID=' + exampleId, 'API_TOKEN=<pasted-token>',
    'CLIENT_SECRET=\${ENV_VALUE}', 'CLIENT_SECRET=process.env.MY_SECRET',
    'TOKEN=secrets.INJECTED_VALUE', 'PASSWORD="***"',
    'API_KEY="test_token"', 'API_KEY=null', 'TOKEN=\${{ secrets.REMOTE }}',
  ].join('\n'))]);
  assert.ok(r.findings.every(x => x.category !== 'secret'), JSON.stringify(r.findings));
});

test('private key contents and attached labels are never copied', () => {
  const head = '-----BEGIN ' + 'PRIVATE KEY-----';
  const tail = '-----END ' + 'PRIVATE KEY-----';
  const body = 'aF9U9ds098s' + 'qLrUqoaDQ9E54AOI';
  const r = scanRepository([
    file('fixtures/deploy.pem', head + '\n' + body + '\n' + tail),
    file(body + '/package.json', '{}'),
  ]);
  assert.equal(find(r, 'secret-private-key').length, 1);
  assert.equal(r.manifests[0].path, '[redacted]/package.json');
  assert.ok(exportsOf(r).every(s => !s.includes(body) && !s.includes(head)));
});

test('auth URI recognizes percent-encoded credentials but not common templates', () => {
  const v = fakePassword();
  const e = v.replace('!', '%21');
  const r = scanRepository([file('db.env', ''), file('.env', [
    'DATABASE_URL=postgres://demo:' + e + '@example.invalid/db',
    'DATABASE_URL=sqlite:///tmp/db',
    'API_ENDPOINT=https://username:password@example.invalid/',
  ].join('\n'))]);
  assert.equal(find(r, 'secret-uri').length, 1);
  assert.ok(exportsOf(r).every(s => !s.includes(v) && !s.includes(e) && !s.includes('example.invalid')));
});

test('Bearer and JWT are heuristics and must not decode payload', () => {
  const bearer = 'Zl0zQxTl5L' + '29Kqjw0B';
  const jwt = ['ey' + 'JhbGciOiJIUzI1NiJ9', 'eyJmaWN0aW9uYWwiOjF9', 'JRleAZtCtwNa7Kz'].join('.');
  const r = scanRepository([file('doc.md', 'Authorization: Bearer ' + bearer + '\nconst example = "' + jwt + '";')]);
  assert.equal(find(r, 'secret-session').length, 2);
  assert.ok(exportsOf(r).every(s => !s.includes(bearer) && !s.includes(jwt) && !s.includes('fictional')));
});

test('filters credential-shaped filename segments even when source never contains those strings', () => {
  const v = fakeGitHub();
  const r = scanRepository([
    file('prefix-' + v + '-end/.env', 'password=' + fakePassword()),
    file(v + '/package.json', '{}'),
    file('password=' + fakePassword() + '/README.md', '# Demo'),
  ]);
  assert.equal(find(r, 'secret-hardcoded')[0].path, '[redacted]/.env');
  assert.equal(r.manifests[0].path, '[redacted]/package.json');
  assert.ok(exportsOf(r).every(s => !s.includes(v) && !s.includes(fakePassword())));
});

test('redacts known credential reused verbatim or percent encoded in another filename', () => {
  const v = fakePassword();
  const r = scanRepository([
    file('src/keys.env', 'hello'),
    file('.env', 'DB_PASSWORD=' + v),
    file('my-' + v + '/package.json', '{}'),
    file('my-' + v.replace('!', '%21') + '/composer.json', '{}'),
  ]);
  assert.equal(r.manifests.length, 2);
  assert.ok(r.manifests.every(m => m.path.startsWith('[redacted]/')));
  assert.ok(exportsOf(r).every(s => !s.includes(v) && !s.includes(v.replace('!', '%21'))));
});

test('same credential embedded in manifest dependency names and values is never exported', () => {
  const a = fakeGitHub();
  const b = fakePassword();
  const r = scanRepository([file('package.json', JSON.stringify({
    name: a, description: b, dependencies: { [a]: '*', other: b },
  }))]);
  assert.equal(r.manifests[0].dependencyCount, 2);
  assert.ok(find(r, 'secret-github').length > 0);
  assert.ok(find(r, 'deps-floating-version').length > 0);
  assert.ok(exportsOf(r).every(s => !s.includes(a) && !s.includes(b) && !s.includes('other')));
});

test('malformed JSON shows fixed error without parser text or contents', () => {
  const marker = 'FAKE_INNER_MARKER_86';
  const r = scanRepository([file('package.json', '{this:' + marker + '}')]);
  assert.equal(r.manifests[0].parsed, false);
  assert.equal(find(r, 'deps-invalid-manifest').length, 1);
  assert.ok(exportsOf(r).every(s => !s.includes(marker)));
});

test('GitHub Actions checks do not expose action names or refs nor flag local/pinned actions', () => {
  const sha = '4'.repeat(40);
  const r = scanRepository([file('.github/workflows/ci.yml', [
    'permissions: write-all', 'jobs:', '    steps:', '      - uses: pretend/app@v1',
    '      - uses: pretend/app@' + sha, '      - uses: ./custom/action', '      # uses: bogus/app@main',
    '      - uses: org/repo/.github/workflows/ci.yml@latest',
  ].join('\n'))]);
  assert.equal(r.signals.ci, true);
  assert.deepEqual(find(r, 'config-actions-floating').map(f => f.line), [4, 8]);
  assert.equal(find(r, 'config-actions-write-all')[0].line, 1);
  assert.ok(exportsOf(r).every(s => !s.includes('pretend/app') && !s.includes(sha)));
});

test('explicit TLS verification disabling rules ignore comments', () => {
  const r = scanRepository([file('.npmrc', '# strict-ssl=false\nstrict-ssl=false\n'),
    file('app.js', '// rejectUnauthorized: false\nconst x = {rejectUnauthorized: false};'),
    file('.env', 'NODE_TLS_REJECT_UNAUTHORIZED=0\nGIT_SSL_NO_VERIFY=false')]);
  const findings = find(r, 'config-tls-verify-off');
  assert.equal(findings.length, 3);
  assert.deepEqual(findings.map(f => f.line), [1, 2, 2]);
  assert.ok(findings.every(f => f.severity === 'high'));
});

test('Docker tags distinguish registry port, explicit version, scratch and image digest', () => {
  const digest = '3'.repeat(64);
  const r = scanRepository([file('Dockerfile', [
    'FROM localhost:5000/base', 'FROM alpine:latest', 'FROM node:22-bookworm', 'FROM scratch',
    'FROM debian@sha256:' + digest, 'FROM \${BASE}', '# FROM ubuntu',
  ].join('\n'))]);
  const matches = find(r, 'config-docker-floating');
  assert.deepEqual(matches.map(f => f.line), [1, 2]);
  assert.ok(exportsOf(r).every(s => !s.includes(digest)));
});

test('repository signals explain a healthy selected fixture without claiming coverage', () => {
  const r = scanRepository([
    file('README.md', '# Start'), file('LICENSE', 'fixture license'),
    file('test/core.test.mjs', 'export {}'), file('.github/workflows/ci.yml', 'name: CI'),
    file('package-lock.json', '{}'), file('.gitignore', 'node_modules'),
    file('package.json', '{"dependencies":{"vue":"^3.5.0"},"devDependencies":{"eslint":"^9.0.0"}}'),
  ]);
  assert.ok(Object.values(r.signals).every(Boolean));
  assert.equal(r.summary.findings, 0);
  assert.deepEqual(r.manifests[0], {
    path: 'package.json', ecosystem: 'npm', dependencyCount: 1, devDependencyCount: 1, parsed: true,
  });
  assert.match(formatReport(r, 'markdown'), /not a CVE audit, token validation, or test run/);
});

test('absence is reported as a selection heuristic, not as a security finding', () => {
  const r = scanRepository([file('pkg/package.json', '{"dependencies":{"a":"*"}}')]);
  assert.ok(codes(r).includes('deps-lockfile-missing'));
  assert.ok(codes(r).includes('quality-readme-missing'));
  assert.ok(codes(r).includes('quality-license-missing'));
  assert.ok(codes(r).includes('quality-ci-missing'));
  assert.ok(codes(r).includes('quality-tests-missing'));
  for (const f of r.findings.filter(f => f.category === 'quality')) {
    assert.equal(f.severity, 'info');
    assert.equal(f.path, null);
  }
});

test('Python and Cargo manifest indicators contain counts only', () => {
  const r = scanRepository([
    file('requirements-dev.txt', ['pip-tools==1.2.3', 'numpy', '# skip', '-r base.txt', 'pytest>=8.2'].join('\n')),
    file('pyproject.toml', '[project]\ndependencies = [\n"mathie>=1",\n"query",\n]\n[project.optional-dependencies]\ndev = ["pytest>=8"]'),
    file('Cargo.toml', '[dependencies]\nsome_dep = "1"\n[dev-dependencies]\nonly_test = "*"'),
  ]);
  assert.deepEqual(r.manifests.map(m => [m.ecosystem, m.dependencyCount, m.devDependencyCount]), [
    ['python', 3, 0], ['python', 2, 1], ['cargo', 1, 1],
  ]);
  for (const out of exportsOf(r)) {
    assert.ok(!out.includes('some_dep') && !out.includes('only_test') && !out.includes('numpy') && !out.includes('pytest'));
  }
});

test('Composer, Go and Deno indicators work with declared support limits', () => {
  const r = scanRepository([
    file('go.mod', 'module demo\nrequire (\n ex.org/pkg v1.2.3\n)\nrequire example.invalid/lib v1.2.4'),
    file('composer.json', '{"require":{"vendor/library":"^4.0"},"require-dev":{"test/lib":"^1.0"}}'),
    file('deno.json', '{"imports":{"lib":"npm:sample@1.2.3"}}'),
    file('sandbox/deno.jsonc', '{ // supported indicator, not parsed\n"imports": {}}'),
  ]);
  assert.deepEqual(r.manifests.map(m => [m.ecosystem, m.dependencyCount, m.devDependencyCount, m.parsed]), [
    ['go', 2, 0, true], ['composer', 1, 1, true], ['deno', 1, 0, true], ['deno', 0, 0, null],
  ]);
  assert.equal(find(r, 'deps-invalid-manifest').length, 0);
});

test('report output is deeply frozen and cannot accept injected fields', () => {
  const r = scanRepository([file('package.json', '{}'), file('.env', 'PASSWORD=' + fakePassword())]);
  assert.ok(Object.isFrozen(r) && Object.isFrozen(r.findings) && Object.isFrozen(r.findings[0]));
  assert.ok(Object.isFrozen(r.manifests[0]) && Object.isFrozen(r.summary.bySeverity) && Object.isFrozen(r.signals));
  assert.throws(() => { r.findings[0].raw = fakePassword(); }, TypeError);
});

test('Russian findings and export localization are complete and deterministic', () => {
  assert.deepEqual(Object.keys(RULE_TEXT_EN), Object.keys(RULE_TEXT_RU));
  const inputs = [file('.env', 'API_KEY=' + fakePassword())];
  const r = scanRepository(inputs, { locale: 'ru' });
  assert.equal(find(r, 'secret-hardcoded')[0].title, RULE_TEXT_RU['secret-hardcoded'].title);
  assert.match(formatReport(r, 'md', { locale: 'ru' }), /^# RepoGuard — отчёт/);
  assert.match(formatReport(r, 'json', { locale: 'ru' }), /Возможный секрет в исходниках/);
  assert.equal(formatReport(scanRepository(inputs), 'json'), formatReport(scanRepository(inputs), 'json'));
});

test('Markdown never creates executable links from labels', () => {
  const r = scanRepository([file('odd`[x](www.example.invalid).js', 'password="' + fakePassword() + '"')]);
  const md = formatReport(r, 'markdown');
  assert.match(md, /`oddˋ\[x\]\(www\.example\.invalid\)\.js`:1/);
  assert.ok(!md.includes('odd`[x]'));
});

test('path-free exports label sources consistently and remove paths from every section', () => {
  const path = 'confidential-company/secret-project/package.json';
  const r = scanRepository([file(path, '{"dependencies":{"placeholder":"*"}}'),
    file('unique-name/.env', 'PASSWORD=' + fakePassword())]);
  assert.ok(formatReport(r, 'json').includes(path));
  const json = formatReport(r, 'json', {includePaths:false});
  const md = formatReport(r, 'markdown', {includePaths:false, locale:'ru'});
  const parsed = JSON.parse(json);
  assert.equal(parsed.pathsIncluded, false);
  assert.equal(parsed.manifests[0].path, 'File 002');
  assert.equal(find(parsed,'deps-floating-version')[0].path, parsed.manifests[0].path);
  assert.match(md, /Исходные имена и пути файлов скрыты/);
  for (const out of [json,md]) {
    assert.ok(!out.includes('confidential-company') && !out.includes('secret-project'));
    assert.ok(!out.includes('unique-name') && !out.includes(fakePassword()));
  }
});

test('excessive distinct sensitive values fail closed on path labels', () => {
  const payload = Array.from({length: 4100}, (_, i) => 'TOKEN=Z8FixturE6_' + i + '_sQ27').join('\n');
  const r = scanRepository([file('.env', payload), file('nested/package.json', '{}')]);
  assert.equal(r.findings[0].path, '[path omitted]');
  assert.equal(r.manifests[0].path, '[path omitted]');
  assert.ok(!formatReport(r, 'json').includes('nested'));
});

test('finding quotas preserve high-severity matches in noisy files', () => {
  const gen = (i) => 'API_KEY=Different_Value_QZ' + String(i).padStart(6, '0') + '\n';
  const lines = Array.from({ length: 95 }, (_, i) => gen(i)).join('');
  const r = scanRepository([file('.env', lines + 'AUTH_TOKEN=' + fakeGitHub())]);
  assert.equal(r.findings[0].ruleId, 'secret-github');
  assert.equal(r.summary.findingsOmitted, 15);
  assert.equal(find(r, 'secret-hardcoded').length, 80);
});

test('whole-report bound and priority are enforced', () => {
  const vals = Array.from({ length: 90 }, (_, i) => 'TOKEN=Fictional_unique' + i + '_Y6\n').join('');
  const files = Array.from({ length: 7 }, (_, i) => file('part' + i + '.js', vals));
  files.push(file('later.js', 'const A = "' + fakeGitHub() + '"'));
  const r = scanRepository(files);
  assert.equal(r.summary.findings, LIMITS.maxFindings);
  assert.ok(r.summary.findingsOmitted > 1);
  assert.equal(r.findings[0].ruleId, 'secret-github');
  assert.equal(Object.values(r.summary.bySeverity).reduce((a,b) => a+b, 0), r.summary.findings);
});

test('records after the maximum are not inspected, but counted', () => {
  const files = Array.from({ length: LIMITS.maxRecords + 10 }, () => ({ path: 'none.png', skipReason: 'unsupported' }));
  const r = scanRepository(files);
  assert.equal(r.summary.filesSeen, LIMITS.maxRecords + 10);
  assert.equal(r.skipped.unsupported, LIMITS.maxRecords);
  assert.equal(r.skipped['file-limit'], 10);
});

test('maximum acceptable analyzed files enforced and report labels bounded', () => {
  const files = Array.from({ length: LIMITS.maxFiles + 2 }, (_, i) => file('e' + i + '.txt', 'ok'));
  const r = scanRepository(files);
  assert.equal(r.summary.filesScanned, LIMITS.maxFiles);
  assert.equal(r.skipped['file-limit'], 2);
  assert.equal(r.summary.filesSkipped, 2);
});

test('aggregate byte limit ignores subsequent records which cannot fit', () => {
  // Byte metadata describes original selected file size even if a test
  // represents the file in fewer actual characters.
  const chunks = Math.floor(LIMITS.maxTotalBytes / LIMITS.maxFileBytes) + 2;
  const r = scanRepository(Array.from({ length: chunks }, (_, i) => file(i + '.txt', 'ok', LIMITS.maxFileBytes)));
  assert.equal(r.summary.bytesScanned, LIMITS.maxTotalBytes);
  assert.equal(r.skipped['total-limit'], 2);
});

test('prototype-like field names and metadata cannot mutate analysis containers', () => {
  const marker = fakePassword();
  const r = scanRepository([
    file('package.json', '{"dependencies":{"__proto__":"*","constructor":"*"}}'),
    { path: 'x.js', text: marker, skipReason: '__proto__' },
  ]);
  assert.equal(r.manifests[0].dependencyCount, 2);
  assert.equal(r.skipped.unreadable, 1);
  assert.ok(exportsOf(r).every(s => !s.includes(marker)));
});
