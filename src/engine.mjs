/**
 * RepoGuard's pure, bounded analysis engine.
 * Does not read files, execute code, or make requests. The caller supplies
 * explicitly selected text records. Reports contain no matched values,
 * snippets, package names, commands, or parser error messages.
 */
export const LIMITS = Object.freeze({
  maxFiles: 1800,
  maxFileBytes: 256 * 1024,
  maxTotalBytes: 16 * 1024 * 1024,
  maxFindings: 250,
  maxRecords: 10000,
  maxPathLength: 240,
  maxManifests: 180,
});

export const SKIP_REASONS = Object.freeze([
  'invalid-path', 'excluded', 'unsupported', 'oversized', 'total-limit',
  'file-limit', 'byte-limit', 'unreadable', 'binary', 'invalid-text', 'duplicate', 'empty',
]);
const SKIP_SET = new Set(SKIP_REASONS);

const EXCLUDED = new Set([
  '.git', '.hg', '.svn', '.bzr', '.venv', 'venv', '.tox', '.mypy_cache',
  '.pytest_cache', '__pycache__', 'node_modules', 'bower_components', 'vendor',
  'dist', 'build', 'target', 'coverage', '.next', '.nuxt', '.svelte-kit',
  '.angular', '.cache', '.turbo', 'out', 'obj', '.gradle', '.idea', '.parcel-cache',
  '.aws', '.ssh', '.gnupg', '.kube', '.docker', '.azure', '.pki', '.config', '.terraform',
]);
const TEXT_NAMES = new Set([
  'dockerfile', 'containerfile', 'makefile', 'justfile', 'procfile', 'jenkinsfile',
  'gemfile', 'rakefile', 'podfile', 'license', 'licence', 'copying', 'notice',
  'readme', 'changelog', 'contributing', 'security', 'authors',
  '.gitignore', '.gitattributes', '.gitmodules', '.dockerignore', '.editorconfig',
  '.npmrc', '.yarnrc', '.pypirc', '.netrc', '.env', '.npmignore', '.flake8',
  '.eslintrc', '.prettierrc', '.babelrc', '.htaccess', '.secrets',
  'go.sum', 'uv.lock', 'poetry.lock', 'cargo.lock', 'yarn.lock', 'gemfile.lock',
  'pipfile', 'pipfile.lock', 'bun.lock', 'composer.lock', 'deno.lock', 'pdm.lock',
  'flake.lock', 'go.mod', 'go.work',
]);
const TEXT_EXT = new Set((
  'txt md mdx markdown rst adoc org csv tsv toml yaml yml json jsonc xml ini cfg conf config properties hcl tf ' +
  'tfvars tfstate sh bash zsh fish ps1 psm1 bat cmd js jsx cjs mjs ts tsx cts mts py pyi pyw rb php phtml ' +
  'go rs java kt kts scala groovy gradle cs fs fsx vb c h cc cpp hpp cxx m mm swift dart lua r jl ex exs erl ' +
  'hrl clj cljs cljc edn ml mli nim zig sol move html htm css scss less svelte vue astro sql graphql gql ' +
  'proto pem key asc kdl'
).split(' '));
const CONTROL_OR_FORMAT = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const DRIVE_OR_ROOT = /^(?:[a-z]:|[/\\])/i;
const TEXT_ENCODER = new TextEncoder();
const SEVERITIES = Object.freeze(['high', 'medium', 'low', 'info']);
const CATEGORY_ORDER = Object.freeze(['secret', 'config', 'dependencies', 'quality']);
const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const rank = (v, ordered) => ordered.indexOf(v);
const PLAIN_OBJECT = (x) => !!x && typeof x === 'object' && !Array.isArray(x);
const sizeValid = (n) => Number.isSafeInteger(n) && n >= 0;

const RULE_DEFINITIONS = {
  'secret-private-key': ['high', 'secret',
    ['Private-key material', 'A private-key header was found. The key body is not included in the report.', 'Confirm whether the key is real. If exposed, revoke or rotate it and move it outside the repository.'],
    ['Закрытый ключ', 'Найден заголовок закрытого ключа. Содержимое ключа в отчёт не включено.', 'Проверьте, настоящий ли это ключ. При раскрытии отзовите или замените его и храните вне репозитория.']],
  'secret-github': ['high', 'secret',
    ['Possible GitHub token', 'A value resembles a GitHub access token.', 'Verify the token locally. If real and exposed, revoke it and issue a narrowly scoped replacement.'],
    ['Возможный токен GitHub', 'Значение похоже на токен доступа GitHub.', 'Проверьте токен локально. Если он настоящий и был раскрыт, отзовите его и выпустите новый с минимальными правами.']],
  'secret-gitlab': ['high', 'secret',
    ['Possible GitLab token', 'A value resembles a GitLab access token.', 'If exposed, revoke the token and re-issue it with limited scope and lifetime.'],
    ['Возможный токен GitLab', 'Значение похоже на токен доступа GitLab.', 'При раскрытии отзовите токен и выпустите новый с ограниченными правами и сроком жизни.']],
  'secret-aws-id': ['medium', 'secret',
    ['Possible AWS access key ID', 'A value resembles an AWS access key identifier. An ID alone does not establish access.', 'Verify the matching credential. If the credential was exposed, rotate it and review use.'],
    ['Возможный идентификатор ключа AWS', 'Значение похоже на идентификатор ключа доступа AWS. Сам идентификатор не даёт доступ.', 'Проверьте связанную учётную запись. Если ключ был раскрыт, замените его и проверьте историю использования.']],
  'secret-slack': ['high', 'secret',
    ['Possible Slack token', 'A value resembles a Slack API token.', 'If exposed, revoke the token and replace it in the secret store.'],
    ['Возможный токен Slack', 'Значение похоже на токен Slack API.', 'При раскрытии отзовите токен и замените его в хранилище секретов.']],
  'secret-stripe': ['high', 'secret',
    ['Possible Stripe secret key', 'A value resembles a Stripe secret or restricted key.', 'Confirm in your dashboard. If exposed, rotate the key and restrict its permissions.'],
    ['Возможный ключ Stripe', 'Значение похоже на закрытый ключ Stripe или ключ с ограниченными правами.', 'Проверьте его в своей панели. При раскрытии замените ключ и ограничьте его права.']],
  'secret-google': ['medium', 'secret',
    ['Possible Google API key', 'A value resembles a Google API key. Such keys may be intentionally public only with appropriate restrictions.', 'Review API, application, and billing restrictions. Rotate if an unrestricted key was exposed.'],
    ['Возможный ключ Google API', 'Значение похоже на ключ Google API. Такой ключ допустимо публиковать только с подходящими ограничениями.', 'Проверьте ограничения API, приложения и расходов. Замените раскрытый ключ без ограничений.']],
  'secret-ai-provider': ['high', 'secret',
    ['Possible model provider key', 'A value resembles a model provider API credential.', 'If it was exposed, revoke it and store the replacement outside source control.'],
    ['Возможный ключ ИИ-провайдера', 'Значение похоже на учётные данные API ИИ-провайдера.', 'При раскрытии отзовите ключ и храните новый вне системы контроля версий.']],
  'secret-session': ['medium', 'secret',
    ['Possible session or bearer token', 'A JWT-shaped value or bearer credential is present. It was not decoded or validated.', 'Verify whether this is an active session or template. If active and exposed, invalidate it.'],
    ['Возможный токен сеанса', 'Найдено значение, похожее на JWT или bearer-токен. Оно не декодировалось и не проверялось.', 'Уточните, активный ли это сеанс. Если активный токен был раскрыт, аннулируйте его.']],
  'secret-uri': ['medium', 'secret',
    ['Credentials embedded in a URL', 'A network URL appears to include a literal user name and password.', 'Move credentials into environment variables or a secret store and check whether the password needs rotation.'],
    ['Учётные данные внутри URL', 'URL, по-видимому, содержит имя пользователя и буквальный пароль.', 'Перенесите учётные данные в переменные окружения или хранилище секретов и проверьте, нужно ли заменить пароль.']],
  'secret-hardcoded': ['medium', 'secret',
    ['Possible hardcoded credential', 'A secret-like property contains a literal value rather than an obvious placeholder or variable reference.', 'Check the file locally. Keep production credentials in a secret store and revoke exposed values.'],
    ['Возможный секрет в исходниках', 'Свойство, похожее на секрет, содержит буквальное значение вместо очевидного шаблона или ссылки на переменную.', 'Проверьте файл локально. Храните реальные данные доступа в хранилище секретов и отзывайте раскрытые значения.']],
  'config-tls-verify-off': ['high', 'config',
    ['TLS verification appears disabled', 'A setting commonly used to disable certificate verification was found.', 'Restore normal verification. For private services, configure the correct trusted certificate authority.'],
    ['Проверка TLS, вероятно, отключена', 'Найдена настройка, обычно отключающая проверку сертификатов.', 'Восстановите проверку. Для внутренних сервисов добавьте подходящий доверенный центр сертификации.']],
  'config-actions-floating': ['low', 'config',
    ['GitHub Action is not pinned to a commit', 'An external action or reusable workflow uses a reference other than a full commit ID.', 'Review the dependency and pin trusted external actions to a verified full commit ID.'],
    ['GitHub Action не закреплён за коммитом', 'Внешний Action или переиспользуемый workflow использует ссылку, отличную от полного идентификатора коммита.', 'Проверьте зависимость и закрепите доверенный внешний Action за проверенным полным идентификатором коммита.']],
  'config-actions-write-all': ['medium', 'config',
    ['Broad workflow token permissions', 'A GitHub Actions workflow requests write access to all supported scopes.', 'Grant only the permissions needed by the relevant jobs.'],
    ['Широкие права токена workflow', 'Workflow GitHub Actions запрашивает право записи во все доступные области.', 'Оставьте только права, необходимые конкретным заданиям.']],
  'config-docker-floating': ['low', 'config',
    ['Floating Docker base image', 'A Docker base image has no version tag, or uses the mutable latest tag.', 'Choose a specific supported version or verified image digest where reproducibility is important.'],
    ['Плавающая версия базового Docker-образа', 'У базового образа нет тега версии либо используется изменяемый тег latest.', 'Для воспроизводимой сборки укажите поддерживаемую версию или проверенный дайджест образа.']],
  'deps-invalid-manifest': ['low', 'dependencies',
    ['Unreadable dependency manifest', 'A supported JSON manifest could not be parsed as a JSON object.', 'Validate the manifest locally and fix its syntax.'],
    ['Не удалось разобрать манифест', 'Поддерживаемый JSON-манифест не разобрался как JSON-объект.', 'Проверьте манифест локально и исправьте синтаксис.']],
  'deps-floating-version': ['low', 'dependencies',
    ['Unconstrained dependency versions', 'A manifest contains at least one dependency without a version constraint or on a floating tag.', 'Choose reviewed constraints and commit the appropriate lockfile for applications.'],
    ['Версии зависимостей без ограничений', 'В манифесте есть зависимость без ограничения версии или с плавающим тегом.', 'Укажите проверенные ограничения и сохраните подходящий lockfile для приложения.']],
  'deps-lockfile-missing': ['info', 'dependencies',
    ['No lockfile detected', 'A supported package manifest was found, but no recognized lockfile was included in the scanned selection.', 'For applications, keep a lockfile if supported by your package manager. Libraries and small selections may not need one.'],
    ['Lockfile не найден', 'Есть поддерживаемый манифест, но среди проверенных файлов нет известного lockfile.', 'Для приложений сохраните lockfile, если его поддерживает менеджер пакетов. Для библиотек он может быть необязателен.']],
  'quality-readme-missing': ['info', 'quality',
    ['No README detected', 'No recognized README was included in the scanned selection.', 'If this selection is the repository root, document what it does and how to start it.'],
    ['README не найден', 'Среди проверенных файлов нет известного README.', 'Если выбран корень репозитория, опишите назначение и порядок запуска.']],
  'quality-license-missing': ['info', 'quality',
    ['No license file detected', 'The scanned selection contains no recognized license or copying file.', 'For a public project, choose a license with the appropriate rights and include its actual text.'],
    ['Файл лицензии не найден', 'Среди проверенных файлов нет известного файла лицензии.', 'Для публичного проекта выберите подходящую лицензию и добавьте её текст.']],
  'quality-tests-missing': ['info', 'quality',
    ['No test files detected', 'No common test-file path or naming convention was found. The scanner does not execute tests.', 'Add automated tests for important behavior or verify they are included in the selection.'],
    ['Файлы тестов не найдены', 'Ни один путь не похож на распространённое имя файла теста. Сканер не запускает тесты.', 'Добавьте тесты для важного поведения или включите существующие тесты в выбранную папку.']],
  'quality-ci-missing': ['info', 'quality',
    ['No CI configuration detected', 'No common CI configuration file was included in the scanned selection.', 'For active projects, consider automated checks on changes.'],
    ['Конфигурация CI не найдена', 'Среди проверенных файлов нет известной конфигурации CI.', 'Для активного проекта настройте автоматические проверки изменений.']],
};

const makeTable = (index) => Object.freeze(Object.fromEntries(
  Object.entries(RULE_DEFINITIONS).map(([id, rule]) => {
    const [title, description, recommendation] = rule[index];
    return [id, Object.freeze({ title, description, recommendation })];
  }),
));
export const RULE_TEXT_EN = makeTable(2);
export const RULE_TEXT_RU = makeTable(3);

/** The accepted path is for intake only, not a sanitized report label. */
export function classifyPath(input, size) {
  function reject(reason) { return { eligible: false, path: null, reason }; }
  if (typeof input !== 'string' || !input || input.length > LIMITS.maxPathLength ||
      CONTROL_OR_FORMAT.test(input) || DRIVE_OR_ROOT.test(input)) return reject('invalid-path');
  const path = input.replace(/\\/g, '/').normalize('NFC');
  const parts = path.split('/');
  if (parts.length > 32 || parts.some(p => !p || p === '.' || p === '..' || p.length > 100 || p !== p.trim())) {
    return reject('invalid-path');
  }
  if (parts.some(p => EXCLUDED.has(p.toLowerCase()))) return reject('excluded');
  if (size !== undefined && !sizeValid(size)) return reject('unreadable');
  if (size !== undefined && size > LIMITS.maxFileBytes) return reject('oversized');
  const base = parts.at(-1).toLowerCase();
  const ext = base.includes('.') ? base.slice(base.lastIndexOf('.') + 1) : '';
  const plausible = TEXT_NAMES.has(base) || TEXT_EXT.has(ext) ||
    /^(?:dockerfile|containerfile)(?:[._-][a-z0-9_-]+)?$/i.test(base) ||
    /^\.env(?:[._-][a-z0-9_.-]+)?$/i.test(base);
  if (!plausible) return reject('unsupported');
  if (size === 0) return reject('empty');
  return { eligible: true, path, reason: null };
}

export const classifyFile = classifyPath;

const PROVIDERS = [
  ['secret-github', /(?<![\w-])(?:gh[pousr]_[A-Za-z0-9]{28,255}|github_pat_[A-Za-z0-9_]{40,255})(?![\w-])/g],
  ['secret-gitlab', /(?<![\w-])glpat-[A-Za-z0-9_-]{20,128}(?![\w-])/g],
  ['secret-aws-id', /(?<![\w-])(?:AKIA|ASIA)[A-Z0-9]{16}(?![\w-])/g],
  ['secret-slack', /(?<![\w-])xox[baprs]-[A-Za-z0-9-]{15,255}(?![\w-])/g],
  ['secret-stripe', /(?<![\w-])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,255}(?![\w-])/g],
  ['secret-google', /(?<![\w-])AIza[A-Za-z0-9_-]{35}(?![\w-])/g],
  ['secret-ai-provider', /(?<![\w-])sk-(?:(?:proj|svcacct)-[A-Za-z0-9_-]{25,255}|ant-api\d{2}-[A-Za-z0-9_-]{25,255})(?![\w-])/g],
  ['secret-session', /(?<![\w-])eyJ[A-Za-z0-9_-]{8,512}\.[A-Za-z0-9_-]{6,1200}\.[A-Za-z0-9_-]{8,512}(?![\w-])/g],
];
// A filename does not establish a credential finding; on display we use
// intentionally broader matching than the source detectors.
const PATH_PROVIDER = /(?:gh[pousr]_[A-Za-z0-9]{28,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{15,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|AIza[A-Za-z0-9_-]{35}|sk-(?:(?:proj|svcacct)-[A-Za-z0-9_-]{25,}|ant-api\d{2}-[A-Za-z0-9_-]{25,})|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,})/;
const KEY_HEAD = /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/g;
const KEY_END = /-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/;
const URI = /\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?|mariadb|mssql):\/\/[^\s:@/"'\\]{1,120}:([^\s@/"'\\]{3,254})@/gi;
const BEARER = /\bbearer[ \t]+([a-z0-9_./~+\-]{12,512}={0,2})(?![\w.\-/=])/gi;

// Start at a prospective key instead of at every space; unsupported syntax
// remains a heuristic blind spot. No property names are emitted in reports.
const ASSIGNMENT = /(?:["']?)(?<![\w./-])([A-Za-z_$][\w$.-]{1,90})(?:["']?)[ \t]*[:=][ \t]*(?:"([^"\r\n]{1,512})"|'([^'\r\n]{1,512})'|([^\s,;#&<>\]}]{1,512})(?=[\s,;#&<>\]}]|$))/g;
const SECRET_LABEL = /(?:^|_)(?:password|passwd|passphrase|api_key|secret_key|client_secret|access_token|auth_token|refresh_token|session_token|webhook_secret|private_key|secret_access_key|token|secret|credentials?)(?:$|_)/;
const TLS_OFF = /\b(?:NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*['"]?0\b|GIT_SSL_NO_VERIFY\s*[:=]\s*['"]?(?:1|true|yes)\b|strict-ssl\s*[:=]\s*['"]?false\b|rejectUnauthorized\s*:\s*false\b)/gi;
const PLACEHOLDER = /^(?:x{4,}|\*+|\.+|(?:0+|1+)|null|none|nil|undefined|true|false|password|passwd|password123|changeme|change[ _-]?me|placeholder|replace[\s_-]?(?:me|this|with[\s_-]?.*)|(?:some|a|the|new|insert|put|paste|example|sample|dummy|fake|redacted|masked|your)[ _-](?:.+)|(?:secret|token|key|password)[ _-](?:goes[ _-])?here|(?:test|demo)[ _-](?:token|key|password|secret)(?:[ _-]\d+)?)$/i;
const REF = /^(?:\$|\{\{|<|process\.env\b|import\.meta\.env\b|os\.(?:getenv|environ)\b|env(?:\.|\[|\()|getenv\(|secrets(?:\.|\[)|settings\.|config\.|context\.|self\.|require\(|\*\*\*)/i;

function isCandidate(value, min = 8) {
  if (typeof value !== 'string') return false;
  const v = value.trim();
  if (v.length < min || v.length > 2300 || REF.test(v) || PLACEHOLDER.test(v)) return false;
  if (/^(?:https?:\/\/|[\w$.]+\(|[\w$.]+\[|[\w$.]+\.[A-Z0-9_]{3,}$)/.test(v)) return false;
  if (/^(?:AKIAIOSFODNN7EXAMPLE|ASIAIOSFODNN7EXAMPLE|(?:[A-Za-z0-9_-]*(?:example|placeholder|your_token)_*){1})$/i.test(v)) return false;
  if (/^([A-Za-z0-9])\1{6,}$/.test(v) || /[\u0000-\u001f]/.test(v)) return false;
  return true;
}

function looksBinary(t) {
  if (t.includes('\0')) return true;
  const sample = t.slice(0, 4096);
  const control = (sample.match(/[\x01-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ufffd]/g) || []).length;
  return control > 5 && control * 40 > sample.length;
}

function redactPath(path, sensitiveValues, purgePaths, segmentCache) {
  if (!path) return null;
  if (purgePaths) return '[path omitted]';
  return path.split('/').map(segment => {
    if (segmentCache.has(segment)) return segmentCache.get(segment);
    const result = redactSegment(segment, sensitiveValues);
    segmentCache.set(segment, result);
    return result;
  }).join('/');
}

function redactSegment(segment, sensitiveValues) {
  let decoded = segment;
  if (/%[0-9a-f]{2}/i.test(segment)) {
    try { decoded = decodeURIComponent(segment); } catch { return '[redacted]'; }
  }
  const candidate = decoded.normalize('NFC');
  if (CONTROL_OR_FORMAT.test(candidate) || /[<>\/\\]/.test(candidate) ||
    /(?:password|passwd|passphrase|api[_-]?key|token|secret|credential)[=:]/i.test(candidate) ||
    candidate.includes('PRIVATE KEY-----') || PATH_PROVIDER.test(candidate)) {
    return '[redacted]';
  }
  const lower = candidate.toLowerCase();
  for (const val of sensitiveValues) {
    if (lower.includes(val)) return '[redacted]';
  }
  return segment;
}

const RECOGNIZED_LOCKS = new Set([
  'package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock',
  'bun.lockb', 'cargo.lock', 'poetry.lock', 'uv.lock', 'pdm.lock', 'pipfile.lock',
  'composer.lock', 'gemfile.lock', 'go.sum', 'deno.lock', 'flake.lock',
]);
const LOCK_EXPECTED = new Set(['npm', 'cargo', 'composer', 'deno']);
const PY_REQ_BASENAME = /^(?:requirements|constraints)(?:[-_.][a-z0-9_-]+)?\.txt$/i;
const COUNT_KEYS = (x) => PLAIN_OBJECT(x) ? Math.min(Object.keys(x).length, 200000) : 0;
const floatingValue = (x) => typeof x === 'string' && /^(?:\*|latest|next|canary|master|main)$/i.test(x.trim());

function plainTomlCounts(source, ecosystem) {
  let section = '';
  let dependencies = 0, dev = 0, floating = false;
  let pepList = null;
  for (const original of source.split('\n')) {
    if (original.length > 8192) continue;
    const line = original.trim();
    if (!line || line.startsWith('#')) continue;
    const head = /^\[([^\]]{1,100})\]\s*(?:#.*)?$/.exec(line);
    if (head) { section = head[1]; pepList = null; continue; }
    if (ecosystem === 'cargo') {
      const pair = /^[\w.-]{1,120}\s*=\s*(.+)$/.exec(line);
      if (!pair) continue;
      if (/(?:^|\.)dev-dependencies$/.test(section)) dev++;
      else if (/(?:^|\.)(?:dependencies|build-dependencies)$/.test(section)) dependencies++;
      else continue;
      if (/^(?:["']\*["']|\{[^}]*\bversion\s*=\s*["']\*["'])/.test(pair[1])) floating = true;
    } else {
      if (section === 'project' && /^dependencies\s*=\s*\[/.test(line)) pepList = 'prod';
      else if (section === 'project.optional-dependencies' && /^[\w.-]+\s*=\s*\[/.test(line)) pepList = 'dev';
      if (pepList) {
        const entries = line.match(/["'][^"'\r\n]{1,500}["']/g) || [];
        if (pepList === 'prod') dependencies += entries.length;
        else dev += entries.length;
        if (entries.some(v => /^["'][A-Za-z0-9_.-]+["']$/.test(v))) floating = true;
        if (line.includes(']')) pepList = null;
      } else if (section === 'tool.poetry.dependencies' || /^tool\.poetry\.group\..+\.dependencies$/.test(section) || section === 'tool.poetry.dev-dependencies') {
        const pair = /^([\w.-]{1,120})\s*=\s*(.+)$/.exec(line);
        if (!pair || pair[1].toLowerCase() === 'python') continue;
        if (section === 'tool.poetry.dependencies') dependencies++;
        else dev++;
        if (/^["']\*["']/.test(pair[2])) floating = true;
      }
    }
  }
  return { dependencies, dev, floating };
}

function readManifest(source, path) {
  const lower = path.toLowerCase(), base = lower.split('/').at(-1);
  let ecosystem;
  if (base === 'package.json') ecosystem = 'npm';
  else if (base === 'composer.json') ecosystem = 'composer';
  else if (base === 'deno.json' || base === 'deno.jsonc') ecosystem = 'deno';
  else if (base === 'cargo.toml') ecosystem = 'cargo';
  else if (base === 'pyproject.toml' || PY_REQ_BASENAME.test(base)) ecosystem = 'python';
  else if (base === 'go.mod') ecosystem = 'go';
  else return null;
  let dependencies = 0, dev = 0, floating = false, parsed = true;
  if (ecosystem === 'cargo' || base === 'pyproject.toml') {
    ({ dependencies, dev, floating } = plainTomlCounts(source, ecosystem));
  } else if (PY_REQ_BASENAME.test(base)) {
    for (const line of source.split('\n')) {
      const v = line.trim();
      if (!v || v.startsWith('#') || v.startsWith('-')) continue;
      if (!/^[\w.-]+(?:\[[\w., -]{1,100}\])?\s*(?:[=<>!~@;]|$)/.test(v)) continue;
      dependencies++;
      if (/^[\w.-]+(?:\[[\w., -]{1,100}\])?(?:\s*#.*)?$/.test(v)) floating = true;
    }
  } else if (ecosystem === 'go') {
    let block = false;
    for (const line of source.split('\n')) {
      const trimmed = line.trim();
      if (/^require\s*\(/.test(trimmed)) { block = true; continue; }
      if (/^\)/.test(trimmed)) { block = false; continue; }
      const pattern = block ? /^\S+\s+v\d/ : /^require\s+\S+\s+v\d/;
      if (pattern.test(trimmed)) dependencies++;
    }
  } else {
    // deno.jsonc is a recognized manifest signal, not treated as invalid
    // when it uses its valid format extensions. Avoid an unsafe ad-hoc parser.
    if (base === 'deno.jsonc') return { ecosystem, dependencies, dev, floating, parsed: null };
    let data;
    try { data = JSON.parse(source.replace(/^\ufeff/, '')); } catch { parsed = false; }
    if (!PLAIN_OBJECT(data)) parsed = false;
    if (parsed) {
      const groups = ecosystem === 'npm' ? ['dependencies', 'optionalDependencies', 'peerDependencies']
        : ecosystem === 'composer' ? ['require'] : ['imports'];
      const devGroup = ecosystem === 'npm' ? 'devDependencies' : ecosystem === 'composer' ? 'require-dev' : null;
      dependencies = groups.reduce((sum, group) => sum + COUNT_KEYS(data[group]), 0);
      dev = devGroup ? COUNT_KEYS(data[devGroup]) : 0;
      const all = devGroup ? [...groups, devGroup] : groups;
      floating = all.some(key => PLAIN_OBJECT(data[key]) && Object.values(data[key]).some(floatingValue));
    }
  }
  return { ecosystem, dependencies, dev, floating, parsed };
}

function noteSignals(signals, path) {
  const lower = path.toLowerCase();
  const base = lower.split('/').at(-1);
  if (/^readme(?:\.|$)/.test(base)) signals.readme = true;
  if (/^(?:license|licence|copying)(?:\.|$)/.test(base)) signals.license = true;
  if (/^(?:\.github\/workflows\/[^/]+\.ya?ml|\.gitlab-ci\.ya?ml|azure-pipelines\.ya?ml|\.circleci\/config\.ya?ml|jenkinsfile|\.travis\.ya?ml|\.woodpecker\.ya?ml)$/.test(lower)) signals.ci = true;
  if (/(?:^|\/)(?:test|tests|__tests__|spec|specs)(?:\/|$)/.test(lower) ||
      /(?:^test_[\w.-]+|(?:^|[_.-])(?:test|spec))\.(?:py|[mc]?[jt]sx?|rs|go|rb|php|java|c|cpp|kt|cs|swift)$/.test(base)) signals.tests = true;
  if (RECOGNIZED_LOCKS.has(base)) signals.lockfile = true;
  if (base === '.gitignore') signals.gitignore = true;
}

function scanLines(source, path, emit, capture) {
  const perFile = { high: 0, medium: 0, low: 0, info: 0 };
  let skipped = 0;
  let row = 0;
  const lower = path.toLowerCase();
  const workflow = /^\.github\/workflows\/[^/]+\.ya?ml$/.test(lower);
  const dockerfile = /^(?:dockerfile|containerfile)(?:[._-]|$)/i.test(lower.split('/').at(-1));
  const track = (id, index, value) => {
    if (value) capture(value);
    const [severity] = RULE_DEFINITIONS[id];
    if (perFile[severity] < 80) emit(id, path, row, index + 1);
    else skipped++;
    perFile[severity]++;
  };

  let keyLinesRemaining = 0;
  for (const line of source.split('\n')) {
    row++;
    if (!line) continue;
    // At most one byte per UTF-16 code unit, and only on a line with a
    // provider/URI/bearer match. Avoid quadratic overlap checks on minified
    // sources or a deliberately repetitive synthetic fixture.
    let mask;
    const cover = (a, b) => { (mask ??= new Uint8Array(line.length)).fill(1, a, b); };
    const isCovered = (a, b) => {
      if (!mask) return false;
      for (let i = a; i < b; i++) if (mask[i]) return true;
      return false;
    };
    const remember = (v) => {
      if (v.length >= 5) capture(v);
    };
    for (const [id, pattern] of PROVIDERS) {
      for (const m of line.matchAll(pattern)) {
        if (!isCandidate(m[0])) continue;
        track(id, m.index, m[0]);
        cover(m.index, m.index + m[0].length);
      }
    }
    // Track limited PEM-like lines in a single pass so repeated unmatched
    // headers cannot cause the engine to rescan the rest of the file.
    if (keyLinesRemaining && KEY_END.test(line)) keyLinesRemaining = 0;
    if (keyLinesRemaining) {
      keyLinesRemaining--;
      const part = line.trim();
      if (/^[A-Za-z0-9+/=]{12,180}$/.test(part)) capture(part);
    }
    for (const m of line.matchAll(KEY_HEAD)) {
      track('secret-private-key', m.index);
      keyLinesRemaining = 1024;
    }
    for (const m of line.matchAll(URI)) {
      const cred = m[1];
      if (!isCandidate(cred, 5)) continue;
      remember(cred);
      remember(tryDecode(cred));
      const valueIndex = m.index + m[0].lastIndexOf(cred);
      if (!isCovered(valueIndex, valueIndex + cred.length)) {
        track('secret-uri', valueIndex, cred);
        cover(valueIndex, valueIndex + cred.length);
      }
    }
    for (const m of line.matchAll(BEARER)) {
      if (!isCandidate(m[1])) continue;
      remember(m[1]);
      const valueIndex = m.index + m[0].lastIndexOf(m[1]);
      if (!isCovered(valueIndex, valueIndex + m[1].length)) {
        track('secret-session', valueIndex, m[1]);
        cover(valueIndex, valueIndex + m[1].length);
      }
    }
    for (const m of line.matchAll(ASSIGNMENT)) {
      const key = m[1].replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/[$.-]+/g, '_').toLowerCase();
      if (!SECRET_LABEL.test(key) || key.endsWith('_name') || key.endsWith('_path') ||
          key.endsWith('_file') || key.endsWith('_url') || key.endsWith('_header') ||
          key.endsWith('_type') || key.endsWith('_enabled') || key.endsWith('_required')) continue;
      const v = (m[2] ?? m[3] ?? m[4]).trim();
      const min = /(?:password|passwd|passphrase)/.test(key) ? 5 : 8;
      if (!isCandidate(v, min)) continue;
      remember(v);
      const ix = m.index + m[0].lastIndexOf(v);
      if (!isCovered(ix, ix + v.length)) track('secret-hardcoded', ix, v);
    }
    if (!/^\s*(?:#|\/\/|\/\*|\*)/.test(line)) {
      for (const m of line.matchAll(TLS_OFF)) track('config-tls-verify-off', m.index);
    }
    if (workflow) {
      const m = /^[ \t]*(?:-[ \t]+)?uses[ \t]*:[ \t]*["']?([^\s#"']+)["']?/.exec(line);
      if (m) {
        const v = m[1], from = v.lastIndexOf('@');
        if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[^\s@]+)?@[^@]+$/.test(v) &&
            from >= 0 && !/^[0-9a-f]{40}$/i.test(v.slice(from + 1))) {
          track('config-actions-floating', line.indexOf('uses'));
        }
      }
      if (/^[ \t]*permissions[ \t]*:[ \t]*["']?write-all\b/.test(line)) {
        track('config-actions-write-all', line.indexOf('permissions'));
      }
    }
    if (dockerfile) {
      const m = /^[ \t]*FROM[ \t]+(?:--platform=[^\s]+[ \t]+)?([^\s#]+)/i.exec(line);
      if (m) {
        const image = m[1], tag = image.split('/').at(-1);
        if (!image.includes('$') && image.toLowerCase() !== 'scratch' &&
            !image.includes('@') && (!tag.includes(':') || /:latest$/i.test(tag))) {
          track('config-docker-floating', line.toLowerCase().indexOf('from'));
        }
      }
    }
  }
  return skipped;
}

function tryDecode(input) {
  if (!input.includes('%')) return input;
  try { return decodeURIComponent(input); } catch { return input; }
}

const SAFE_REPORTS = new WeakSet();
function freezeDeep(x) {
  if (x && typeof x === 'object' && !Object.isFrozen(x)) {
    for (const value of Object.values(x)) freezeDeep(value);
    Object.freeze(x);
  }
  return x;
}

export function scanRepository(inputs, options = {}) {
  if (!Array.isArray(inputs)) throw new TypeError('Expected an array of selected file records');
  const ru = options?.locale === 'ru';
  const skip = Object.fromEntries(SKIP_REASONS.map(reason => [reason, 0]));
  const needed = inputs.length;
  const checked = Math.min(needed, LIMITS.maxRecords);
  skip['file-limit'] += needed - checked;
  const fileSet = new Set();
  const signals = { readme: false, license: false, tests: false, ci: false, lockfile: false, manifest: false, gitignore: false };
  const manifestResults = [];
  let manifestCount = 0, lockExpected = false;
  let bytesScanned = 0, filesScanned = 0, dropped = 0;
  const findingsBySeverity = Object.fromEntries(SEVERITIES.map(s => [s, []]));
  const seenCounts = Object.fromEntries(SEVERITIES.map(s => [s, 0]));
  // Sensitive values live only while computing report-safe path labels.
  // Never emit any of these values and fail closed on excessive churn.
  const values = new Set();
  let purgePaths = false;
  function capture(value) {
    if (purgePaths || typeof value !== 'string' || value.length < 5 || value.length > 2300) return;
    const normalized = value.normalize('NFC').toLowerCase();
    values.add(normalized);
    if (values.size > 4096) { purgePaths = true; values.clear(); }
  }
  function emit(ruleId, path, line, column) {
    const [severity, category] = RULE_DEFINITIONS[ruleId];
    seenCounts[severity]++;
    const target = findingsBySeverity[severity];
    if (target.length >= LIMITS.maxFindings) return;
    target.push({ ruleId, severity, category, path, line, column });
  }

  for (let i = 0; i < checked; i++) {
    const file = inputs[i];
    if (!PLAIN_OBJECT(file)) { skip.unreadable++; continue; }
    if (file.skipReason !== undefined && file.skipReason !== null) {
      skip[SKIP_SET.has(file.skipReason) ? file.skipReason : 'unreadable']++;
      continue;
    }
    const gate = classifyPath(file.path, file.size);
    if (!gate.eligible) { skip[gate.reason]++; continue; }
    if (fileSet.has(gate.path)) { skip.duplicate++; continue; }
    if (filesScanned >= LIMITS.maxFiles) { skip['file-limit']++; continue; }
    if (typeof file.text !== 'string') { skip['invalid-text']++; continue; }
    if (!file.text) { skip.empty++; continue; }
    // A JS UTF-16 code unit needs at least this much UTF-8 room. Avoid encoding
    // an already impossibly large input.
    if (file.text.length > LIMITS.maxFileBytes) { skip.oversized++; continue; }
    const bytes = Math.max(file.size || 0, TEXT_ENCODER.encode(file.text).length);
    if (bytes > LIMITS.maxFileBytes) { skip.oversized++; continue; }
    if (bytesScanned + bytes > LIMITS.maxTotalBytes) { skip['total-limit']++; continue; }
    if (looksBinary(file.text)) { skip.binary++; continue; }
    const path = gate.path;
    fileSet.add(path);
    filesScanned++;
    bytesScanned += bytes;
    const source = file.text;
    noteSignals(signals, path);
    dropped += scanLines(source, path, emit, capture);

    const manifest = readManifest(source, path);
    if (manifest) {
      signals.manifest = true;
      manifestCount++;
      if (LOCK_EXPECTED.has(manifest.ecosystem)) lockExpected = true;
      if (manifestResults.length < LIMITS.maxManifests) manifestResults.push({
        path, ecosystem: manifest.ecosystem, dependencyCount: manifest.dependencies,
        devDependencyCount: manifest.dev, parsed: manifest.parsed,
      });
      if (manifest.floating) emit('deps-floating-version', path, 1, 1);
      if (manifest.parsed === false) emit('deps-invalid-manifest', path, 1, 1);
    }
  }

  if (filesScanned > 0) {
    if (lockExpected && !signals.lockfile) emit('deps-lockfile-missing', null, null, null);
    if (!signals.readme) emit('quality-readme-missing', null, null, null);
    if (!signals.license) emit('quality-license-missing', null, null, null);
    if (!signals.tests) emit('quality-tests-missing', null, null, null);
    if (!signals.ci) emit('quality-ci-missing', null, null, null);
  }

  const segmentCache = new Map();
  const findings = SEVERITIES.flatMap(s => findingsBySeverity[s]).sort((a, b) =>
    rank(a.severity, SEVERITIES) - rank(b.severity, SEVERITIES) ||
    rank(a.category, CATEGORY_ORDER) - rank(b.category, CATEGORY_ORDER) ||
    compare(a.path || '', b.path || '') || (a.line || 0) - (b.line || 0) ||
    (a.column || 0) - (b.column || 0) || compare(a.ruleId, b.ruleId)
  ).slice(0, LIMITS.maxFindings).map((f, index) => ({
    id: 'RG-' + String(index + 1).padStart(3, '0'),
    ...f,
    path: redactPath(f.path, values, purgePaths, segmentCache),
    ...(ru ? RULE_TEXT_RU : RULE_TEXT_EN)[f.ruleId],
    redacted: f.category === 'secret' ? '[REDACTED]' : null,
  }));
  const bySeverity = Object.fromEntries(SEVERITIES.map(s => [s, 0]));
  const byCategory = Object.fromEntries(CATEGORY_ORDER.map(c => [c, 0]));
  for (const f of findings) { bySeverity[f.severity]++; byCategory[f.category]++; }
  const manifests = manifestResults.map(m => ({ ...m, path: redactPath(m.path, values, purgePaths, segmentCache) }));
  values.clear();
  const total = Object.values(seenCounts).reduce((a, b) => a + b, 0);
  const report = freezeDeep({
    schemaVersion: 1,
    summary: {
      filesSeen: needed, filesScanned, filesSkipped: needed - filesScanned, bytesScanned,
      findings: findings.length, findingsOmitted: Math.max(0, total + dropped - findings.length),
      manifests: manifestCount, bySeverity, byCategory,
    },
    findings, manifests, signals, skipped: skip,
  });
  SAFE_REPORTS.add(report);
  return report;
}

export const analyzeFiles = scanRepository;

function markdownText(v) {
  // Escape path/title text for Markdown outputs. In particular, prevent
  // link/image/HTML syntax from entering via an attacker-chosen file name.
  return String(v ?? '').replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]))
    .replace(/[\\`*_{}\[\]()!#|]/g, '\\$&');
}
const codeLabel = (v) => '`' + v.replaceAll('`', 'ˋ') + '`';

export function formatReport(report, kind = 'json', options = {}) {
  if (!SAFE_REPORTS.has(report)) throw new TypeError('Expected an original immutable RepoGuard report');
  const ru = options?.locale === 'ru';
  const includePaths = options?.includePaths !== false;
  const names = new Map();
  function display(path) {
    if (!path || includePaths) return path;
    if (!names.has(path)) names.set(path, (ru ? 'Файл ' : 'File ') + String(names.size + 1).padStart(3, '0'));
    return names.get(path);
  }
  const findings = report.findings.map(f => ({ ...f, path: display(f.path), ...(ru ? RULE_TEXT_RU : RULE_TEXT_EN)[f.ruleId] }));
  const manifests = report.manifests.map(m => ({ ...m, path: display(m.path) }));
  if (kind === 'json') return JSON.stringify({
    ...report, ...(!includePaths ? { pathsIncluded: false } : {}), findings, manifests,
  }, null, 2) + '\n';
  if (kind !== 'markdown' && kind !== 'md') throw new TypeError('Unsupported report format');
  const s = report.summary;
  const body = [
    ru ? '# RepoGuard — отчёт' : '# RepoGuard report',
    '',
    ru ? 'Локальные эвристические проверки. Это не база CVE, не проверка действительности токенов и не запуск тестов.'
      : 'Local heuristic checks. This is not a CVE audit, token validation, or test run.',
    '',
    ru ? `Проверено файлов: ${s.filesScanned} из ${s.filesSeen}. Пропущено: ${s.filesSkipped}. Показано замечаний: ${s.findings}.`
      : `Files scanned: ${s.filesScanned} of ${s.filesSeen}. Skipped: ${s.filesSkipped}. Findings shown: ${s.findings}.`,
  ];
  if (!includePaths) body.push(ru ? 'Исходные имена и пути файлов скрыты.' : 'Original names and relative paths are hidden.');
  if (s.findingsOmitted) body.push(ru ? `Не показано из-за лимита: ${s.findingsOmitted}.` : `Omitted by cap: ${s.findingsOmitted}.`);
  for (const f of findings) {
    body.push('', `## ${f.id} · ${f.severity.toUpperCase()} · ${markdownText(f.title)}`, '');
    if (f.path) body.push(`**${ru ? 'Файл' : 'File'}:** ${codeLabel(f.path)}${f.line ? `:${f.line}` : ''}`, '');
    if (f.redacted) body.push(`**${ru ? 'Значение' : 'Value'}:** ${markdownText(f.redacted)}`, '');
    body.push(markdownText(f.description), '', markdownText(f.recommendation));
  }
  if (manifests.length) {
    body.push('', ru ? '## Манифесты (приблизительные показатели)' : '## Manifests (approximate indicators)', '');
    for (const m of manifests) {
      body.push(`- ${codeLabel(m.path)} · ${m.ecosystem} · ${m.dependencyCount} + ${m.devDependencyCount} dev`);
    }
  }
  return body.join('\n') + '\n';
}
