// Motor estático: recorre el árbol de sintaxis y sigue cada dato desde que entra hasta donde hace daño.
// ponytail: no cruza funciones ni ficheros, y no entiende listas de permitidos (if x in ALLOWED).
// Para eso haría falta un grafo de llamadas; Semgrep o CodeQL ya lo hacen.
import { parser as python } from '@lezer/python'
import { parser as javascript } from '@lezer/javascript'
import { parser as java } from '@lezer/java'
import { parser as php } from '@lezer/php'
import { RULES, SEVERITIES } from './rules.js'

const PARSERS = { python, javascript: javascript.configure({ dialect: 'jsx ts' }), java, php }

// ── De dónde entran los datos ─────────────────────────
const SOURCES = {
  python: /^((flask\.|self\.)?request\.(args|form|values|json|data|files|cookies|headers|GET|POST|FILES|COOKIES|body|query_params|path_params|query_string|url|path|get_json|get_data)\b|(raw_)?input\(|sys\.argv\b)/,
  javascript: /^((ctx\.|context\.)?(req|request)\.(query|body|params|headers|cookies|files?|url|originalUrl|param|get|header|json|text|formData)\b|ctx\.(query|params)\b|(window\.|document\.|self\.)?location\.(search|hash|href|pathname)\b|document\.(URL|cookie|referrer)\b|window\.name\b|process\.argv\b|event\.(queryStringParameters|pathParameters|body)\b)/,
  java: /^(\w*req(uest)?\.(getParameter\w*|getHeaders?|getQueryString|getCookies|getInputStream|getReader|getPathInfo|getRequestUR[IL]|getPart)\b|(scanner|sc)\.next(Line)?\(|args\[)/i,
  php: /^(\$_(GET|POST|REQUEST|COOKIE|FILES)\b|\$_SERVER\[['"](HTTP_|QUERY_STRING|REQUEST_URI|PHP_SELF|PATH_INFO)|\$argv\b|\$request\.(input|get|query|post|all|cookie|header)\b)/,
}

// ── Qué funciones limpian un dato, y para qué ─────────
const CLEAN_ALL = /^(int|float|bool|len|abs|round|Number|parseInt|parseFloat|Boolean|intval|floatval|count|strlen|bin2hex|(Integer|Long|Double|Float|Boolean)\.(parse\w+|valueOf)|(java\.util\.)?UUID\.fromString|(uuid\.)?UUID|(hashlib\.)?(md5|sha1|sha256|sha512)|hash|password_hash|crypto\.createHash)$|(^|\.)(test|includes|startsWith|endsWith|startswith|endswith|equals|equalsIgnoreCase|isdigit|isalnum|isnumeric|has|contains|containsKey|hexdigest|digest|matches|indexOf|size|length|exists|is_file)$/
const CLEAN = [
  [/(^|\.)(escape|e|htmlspecialchars|htmlentities|strip_tags|escapeHtml|escape_html|sanitize|sanitizeHtml|forHtml\w*|escapeHtml4|htmlEscape|bleach\.clean|createTextNode|clean)$/, ['html']],
  [/^((urllib\.parse\.)?(quote|quote_plus|urlencode)|encodeURIComponent|rawurlencode|http_build_query|URLEncoder\.encode)$/, ['html', 'path', 'url']],
  [/^(shlex\.quote|pipes\.quote|escapeshellarg)$/, ['cmd']],
  [/(^|\.)(real_escape_string|mysqli_real_escape_string|escapeId|quote_ident|literal|Identifier)$/, ['sql']],
  [/(^|\.)(basename|secure_filename|getFileName)$/, ['path']],
]
// Leen o consultan algo: lo que devuelven ya no es el dato de entrada
const OPAQUE = /(^|\.)(open|execute\w*|query\w*|fetch\w*|find\w*|filter|first|one|read\w*|connect|render\w*|jsonify|send\w*|cursor|prepare\w*|file_get_contents|fopen|get_object_or_404)$/
const FORMATS = /(^|\.)(format|formatted|concat|sprintf|vsprintf)$/
const KEEPS_TEXT = /(^|\.)(text|dedent|strip|trim|str|String|toString|replace|lower|upper|toLowerCase|toUpperCase|join|raw|unsafe|Markup|new(URL|String|StringBuilder|StringBuffer))$/

const SQL_WORD = /\b(select|insert\s+into|update|delete\s+from|drop|create|alter|where|from|union|replace\s+into|call)\b/i
const DBISH = /(db|conn|connection|cur|cursor|pool|sql|stmt|statement|pdo|mysqli?|session|jdbc\w*|em|entityManager|knex|sequelize|client)$/i
const SECRET_NAME = /(passw(or)?d|passwd|pwd|secret|token|api_?key|access_?key|private_?key|credential|db_?pass)/i
const NOT_SECRET_NAME = /(url|uri|field|name|label|placeholder|id|type|header|error|message|msg|path|file|regex|pattern|length|prefix|param|key_?name|hash|env)$/i
const PLACEHOLDER = /^(change|your|example|xxx|test|todo|dummy|placeholder|none|null|undefined|insert|replace|<|\*|\.\.\.|\$\{|\{\{|%|process\.env|env[:.])|^(.)\2+$|_env$|_here$/i
const KNOWN_TOKEN = /\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|gh_pat_\w{10,}|AKIA[0-9A-Z]{16}|sk_live_\w{10,}|sk-(ant-|proj-)?[\w-]{20,}|xox[abprs]-[\w-]{10,}|AIza[\w-]{30,}|glpat-[\w-]{16,}|eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]+)|-----BEGIN [A-Z ]*PRIVATE KEY-----|\b[a-z][a-z0-9+]*:\/\/[^/\s:@]+:[^@\s/{$]+@/

const FUNCTIONS = new Set(['FunctionDefinition', 'FunctionDeclaration', 'FunctionExpression', 'ArrowFunction', 'LambdaExpression', 'MethodDeclaration', 'ConstructorDeclaration'])
const BRANCHES = /^(If|For|Foreach|EnhancedFor|While|Do|Try|Switch|Match|Case)\w*$/
const CALLS = new Set(['CallExpression', 'MethodInvocation', 'NewExpression', 'ObjectCreationExpression'])
const MEMBERS = new Set(['MemberExpression', 'SubscriptExpression', 'FieldAccess', 'ArrayAccess', 'ScopedExpression'])
const NAMES = new Set(['VariableName', 'Identifier', 'Name', 'VariableDefinition', 'Definition'])
const STRINGS = new Set(['String', 'StringLiteral', 'TemplateString', 'FormatString', 'ContinuedString', 'HeredocString', 'TextBlock', 'ShellExpression'])
const CONTAINERS = new Set(['ArrayExpression', 'TupleExpression', 'DictionaryExpression', 'ObjectExpression', 'SetExpression', 'ArrayInitializer'])

// Un valor: `parts` son los trozos que no son fijos, `built` dice si se ha montado un texto con ellos
const FIXED = { parts: [], built: false, text: '' }
const union = (vals, extra) => ({ parts: vals.flatMap(v => v.parts), built: vals.some(v => v.built), text: vals.map(v => v.text).join(''), ...extra })
const kids = n => { const out = []; for (let c = n.firstChild; c; c = c.nextSibling) if (!/Comment$/.test(c.name)) out.push(c); return out }

const parserFor = (code, language) => (language === 'php' && !code.includes('<?') ? php.configure({ top: 'Program' }) : PARSERS[language])
export const analyze = (code, language, lang = 'es') => run(code, parserFor(code, language), language, lang)

/** Línea del primer trozo que el analizador no entiende, o null. */
export function firstSyntaxError(code, language) {
  let line = null
  parserFor(code, language).parse(code).iterate({ enter: n => { if (line === null && n.type.isError) line = code.slice(0, n.from).split('\n').length } })
  return line
}

function run(code, parser, language, lang) {
  const found = new Map()
  const lines = code.split('\n')
  const starts = [0]
  for (let i = 0; i < code.length; i++) if (code[i] === '\n') starts.push(i + 1)
  const lineAt = pos => { let a = 0, b = starts.length - 1; while (a < b) { const m = (a + b + 1) >> 1; if (starts[m] <= pos) a = m; else b = m - 1 } return a + 1 }
  const text = n => code.slice(n.from, n.to)
  const flat = n => text(n).replace(/\s+/g, '').replace(/->|\?\.|::/g, '.').replace(/^\\/, '')
  const at = n => ({ line: lineAt(n.from), code: lines[lineAt(n.from) - 1].trim() })
  const unknown = n => ({ parts: [{ tainted: false, clean: [], trace: [at(n)] }], built: false, text: '' })
  const source = n => ({ parts: [{ tainted: true, clean: /location\.pathname$|document\.URL$/.test(flat(n)) ? ['url'] : [], trace: [at(n)] }], built: false, text: '' })

  let scope = { vars: new Map(), parent: null, route: null }
  let branches = 0

  function report(id, node, { severity, trace = [], certain = true, mask } = {}) {
    const rule = RULES[id], here = at(node)
    const hide = s => (mask ? s.split(mask).join(mask.slice(0, 4) + '•••') : s)
    const old = found.get(`${id}:${here.line}`)
    const sev = severity ?? rule.severity
    if (old && SEVERITIES.indexOf(old.severity) <= SEVERITIES.indexOf(sev)) return
    const steps = [...trace, here].filter((s, i, all) => all.findIndex(o => o.line === s.line) === i)
    found.set(`${id}:${here.line}`, {
      rule: id, type: rule.type, severity: sev, line: here.line, certain, source: 'static',
      evidence: hide(here.code), trace: certain && trace.length ? steps.map(s => ({ ...s, code: hide(s.code) })) : [],
      ...rule.text[lang], code: rule.code[language] ?? '',
    })
  }
  /** Avisa si el valor trae datos del usuario; con `built`, también si se ha montado con algo de origen desconocido. */
  function flag(id, node, val, cls, { built = false } = {}) {
    const bad = val.parts.filter(p => !p.clean.includes(cls)), user = bad.find(p => p.tainted)
    if (user) return report(id, node, { trace: user.trace })
    if (built && val.built && bad.length) report(id, node, { severity: RULES[id].severity === 'CRÍTICO' ? 'ALTO' : 'MEDIO', certain: false })
  }

  // ── Variables ───────────────────────────────────────
  const holder = name => { for (let s = scope; s; s = s.parent) if (s.vars.has(name)) return s }
  const lookup = name => holder(name)?.vars.get(name)
  function store(name, val, node, { merge = false, declare = false } = {}) {
    const where = declare || language === 'python' ? scope : holder(name) ?? scope
    const old = lookup(name)
    const step = at(node)
    const next = { ...val, parts: val.parts.map(p => ({ ...p, trace: [...p.trace, step] })) }
    where.vars.set(name, old && (merge || branches) ? union([old, next], { text: old.text + next.text }) : next)
  }

  // ── Valor de una expresión ──────────────────────────
  function args(call) {
    const list = kids(call).find(c => c.name === 'ArgList' || c.name === 'ArgumentList')
    const out = []; let cur = []
    const push = () => { if (cur.length) out.push(cur.length > 2 && cur[1].name === 'AssignOp' ? { name: text(cur[0]), node: cur[2] } : { node: cur.at(-1) }); cur = [] }
    for (const c of list ? kids(list) : []) { if (c.name === '(' || c.name === ')') continue; if (c.name === ',') push(); else cur.push(c) }
    push()
    return out
  }
  function callee(call) {
    const cs = kids(call).filter(c => c.name !== 'ArgList' && c.name !== 'ArgumentList')
    if (cs[0]?.name === 'new') return { full: 'new' + (cs[1] ? flat(cs[1]) : ''), method: cs[1] ? flat(cs[1]) : '', recv: null }
    if (call.name === 'MethodInvocation') {
      const m = cs.find(c => c.name === 'MethodName'), recv = cs[0] === m ? null : cs[0]
      return { full: (recv ? flat(recv) + '.' : '') + flat(m ?? call), method: m ? flat(m) : '', recv }
    }
    const f = cs[0]
    if (!f) return { full: '', method: '', recv: null }
    const inner = MEMBERS.has(f.name) ? kids(f) : null
    return { full: flat(f), method: inner ? flat(inner.at(-1)) : flat(f), recv: inner ? inner[0] : null }
  }

  function interpolated(n) {
    if (n.name === 'HeredocString' || n.name === 'ShellExpression') {
      const names = n.name === 'HeredocString' && /^<<<\s*'/.test(text(n)) ? [] : text(n).match(/\$\w+/g) ?? []
      return union(names.map(v => lookup(v) ?? (SOURCES.php.test(v) ? source(n) : unknown(n))), { built: names.length > 0, text: text(n) })
    }
    if (n.name === 'ContinuedString') return union(kids(n).map(value))
    const holes = kids(n).filter(c => !/^(Escape|InterpolationContent|["'`])/.test(c.name))
    let lit = '', pos = n.from
    for (const h of holes) { lit += code.slice(pos, h.from); pos = h.to }
    lit += code.slice(pos, n.to)
    const vals = holes.map(h => (/^(Interpolation|FormatReplacement)$/.test(h.name) ? value(kids(h).find(c => !/^(\{|\}|\$\{|Interpolation|Format)/.test(c.name)) ?? h) : value(h)))
    return union(vals, { built: holes.length > 0, text: lit.replace(/^\w{0,2}["'`]+|["'`]+$/g, ''), lead: holes.length ? code.slice(n.from, holes[0].from).replace(/^\w{0,2}["'`]+/, '') : undefined })
  }

  function binary(n) {
    const cs = kids(n), op = text(cs[1] ?? n), a = cs[0], b = cs.at(-1)
    if (['+', '.'].includes(op)) {
      const l = value(a), r = value(b)
      return union([l, r], { built: l.built || r.built || !!(l.text || r.text), lead: l.lead ?? (l.parts.length ? '' : l.text) })
    }
    if (op === '%' && language === 'python') { const l = value(a); return l.text ? union([l, value(b)], { built: true, text: l.text }) : FIXED }
    if (['||', '??', 'or', '?:'].includes(op)) return union([value(a), value(b)])
    if (['&&', 'and'].includes(op)) return value(b)
    if (op === '*') { const l = value(a); return l.text ? { ...l, parts: [] } : FIXED }
    return FIXED
  }

  function callValue(n) {
    const { full, method, recv } = callee(n), as = args(n)
    if (CLEAN_ALL.test(full)) return FIXED
    if (as.some(a => a.name === 'type' && /^(int|float)$/.test(text(a.node)))) return FIXED
    if (SOURCES[language].test(flat(n))) { const v = source(n), c = CLEAN.find(([re]) => re.test(full)); return c ? { ...v, parts: v.parts.map(p => ({ ...p, clean: c[1] })) } : v }
    const vals = as.map(a => value(a.node)), from = recv ? value(recv) : FIXED
    const clean = CLEAN.find(([re]) => re.test(full))
    if (clean) return union([from, ...vals], { text: '', built: false, parts: [from, ...vals].flatMap(v => v.parts).map(p => ({ ...p, clean: [...p.clean, ...clean[1]] })) })
    if (OPAQUE.test(full)) return unknown(n)
    if (FORMATS.test(full)) return union([from, ...vals], { built: true, lead: undefined })
    const all = union([from, ...vals])
    const keeps = KEEPS_TEXT.test(full)
    return { parts: all.parts.length || keeps ? all.parts : unknown(n).parts, built: keeps && all.built, text: keeps || /join$/.test(method) ? all.text : '', lead: keeps ? vals[0]?.lead : undefined }
  }

  function value(n) {
    if (!n) return FIXED
    if (STRINGS.has(n.name)) return interpolated(n)
    if (/^(Number|Integer|Float|IntegerLiteral|FloatingPointLiteral|Boolean|BooleanLiteral|None|null|NullLiteral|CharacterLiteral|RegExp|UnaryExpression)$/.test(n.name) || FUNCTIONS.has(n.name)) return FIXED
    if (n.name === 'BinaryExpression') return binary(n)
    if (CALLS.has(n.name)) return callValue(n)
    if (n.name === 'TaggedTemplateExpression') return FIXED // sql`…` y similares ya separan los datos
    if (n.name === 'ConditionalExpression' || n.name === 'TernaryExpression') {
      const cs = kids(n)
      return union(language === 'python' ? [value(cs[0]), value(cs.at(-1))] : [value(cs[2]), value(cs.at(-1))])
    }
    if (n.name === 'CastExpression') return /^\((int|integer|float|double|bool|boolean|long|short)\)/i.test(flat(n)) ? FIXED : value(kids(n).at(-1))
    if (MEMBERS.has(n.name)) {
      const f = flat(n)
      if (SOURCES[language].test(f)) return /\.length$/.test(f) ? FIXED : source(n)
      if (/\.length$/.test(f)) return FIXED
      const known = lookup(f)
      if (known) return known
      const base = value(kids(n)[0])
      return base.parts.length ? { parts: base.parts, built: false, text: '' } : unknown(n)
    }
    if (NAMES.has(n.name)) {
      const name = flat(n)
      if (SOURCES[language].test(name)) return source(n)
      return lookup(name) ?? (/^\$?[A-Z][A-Z0-9_]+$/.test(name) ? FIXED : unknown(n))
    }
    const inner = kids(n).filter(c => !/^(PropertyDefinition|PropertyName|TypeName|[^\w]+)$/.test(c.name))
    return union(inner.map(value), CONTAINERS.has(n.name) ? { built: false, container: true } : {})
  }

  // ── Dónde hacen daño ────────────────────────────────
  function checkCall(n) {
    const { full, method, recv } = callee(n), as = args(n), recvText = recv ? flat(recv) : ''
    const arg = i => as.filter(a => !a.name)[i]?.node
    const kw = name => as.find(a => a.name === name)?.node
    const is = (re, s = full) => re.test(s)
    const all = n.name && text(n)
    const v0 = value(arg(0))
    const url = (id, node) => { const v = value(node); if (!/^(\/[^/]|https?:\/\/[^/]+\/)/.test(v.lead ?? '')) flag(id, n, v, 'url') }

    // SQL
    if (is(/^(execute\w*|query\w*|raw|read_sql\w*|exec|prepare\w*|all|get|run|each|fetch_?(all|one|row|val)|select|update|insert|delete|statement|create(Native)?Query|whereRaw|selectRaw|orderByRaw|\$(query|execute)RawUnsafe|(mysqli|pg|sqlite|mssql|oci)_(multi_)?(query|prepare|parse|exec))$/, method)) {
      const strong = is(/^(execute\w*|executeQuery|create(Native)?Query|read_sql\w*|\w+_(query|prepare|parse|exec)|\w*Raw\w*|raw)$/, method)
      for (const a of as.slice(0, /^\w+_/.test(method) ? 2 : 1)) {
        const v = value(a.node)
        if (v.container) continue
        if (SQL_WORD.test(v.text) || (!v.text && (DBISH.test(recvText) || (strong && language !== 'python' && !recv)))) flag('sql', n, v, 'sql', { built: SQL_WORD.test(v.text) })
      }
    }
    // Comandos
    const shell = kw('shell') && text(kw('shell')) === 'True' || /shell:\s*true/.test(all)
    if ((language === 'python' && (is(/^(os\.(system|popen)|subprocess\.getoutput|subprocess\.getstatusoutput|commands\.getoutput)$/) || (is(/^(subprocess\.)?(run|call|Popen|check_output|check_call)$/) && shell)))
      || (language === 'javascript' && (is(/^((child_process|cp)\.)?exec(Sync)?$/) || (is(/^((child_process|cp)\.)?(spawn|execFile)(Sync)?$/) && shell)))
      || (language === 'php' && is(/^(exec|shell_exec|system|passthru|popen|proc_open|pcntl_exec)$/))) flag('cmd', n, v0, 'cmd', { built: true })
    if (language === 'java') {
      if (is(/getRuntime\(\)\.exec$/)) flag('cmd', n, v0, 'cmd', { built: true })
      if (full === 'newProcessBuilder' && /"-c"|"\/c"/i.test(all)) for (const a of as) flag('cmd', n, value(a.node), 'cmd', { built: true })
    }
    // Código dinámico
    if ((language === 'python' && is(/^(eval|exec)$/)) || (language === 'javascript' && is(/^((window|globalThis)\.)?eval$|^newFunction$|^Function$/)) || (language === 'php' && is(/^(eval|assert|create_function)$/))) {
      const v = union(as.map(a => value(a.node))), user = v.parts.find(p => p.tainted)
      if (v.parts.length) report('code', n, user ? { trace: user.trace } : { severity: 'ALTO', certain: false })
    }
    if (language === 'javascript' && is(/^(window\.)?set(Timeout|Interval)$/) && arg(0) && !FUNCTIONS.has(arg(0).name) && v0.built) flag('code', n, v0, 'code')
    // Deserialización
    if ((language === 'python' && (is(/^(c?[pP]ickle|dill|marshal|shelve|jsonpickle)\.(loads?|decode|open|Unpickler)$/) || (is(/^yaml\.(load|load_all|unsafe_load)$/) && !/Safe|safe|BaseLoader/.test(all))))
      || (language === 'php' && full === 'unserialize' && !/allowed_classes['"]\s*=>\s*false/.test(all)) || (language === 'java' && full === 'newObjectInputStream') || (language === 'javascript' && is(/(^|\.)unserialize$/))) {
      const user = v0.parts.find(p => p.tainted)
      if (user) report('deser', n, { trace: user.trace })
      else if (v0.parts.length) report('deser', n, { severity: 'MEDIO', certain: false })
    }
    // Plantillas y HTML
    if (language === 'python') {
      if (is(/(^|\.)(render_template_string|from_string|Template)$/)) flag('ssti', n, v0, 'none', { built: true })
      if (is(/(^|\.)(Markup|mark_safe|HttpResponse|make_response|HTMLResponse)$/) && !v0.container) flag('xss', n, v0, 'html')
    }
    if (language === 'javascript') {
      if (is(/^document\.write(ln)?$/)) flag('xss', n, v0, 'html', { built: true })
      if (method === 'insertAdjacentHTML') flag('xss', n, value(arg(1)), 'html', { built: true })
      if (method === 'html' && recv) flag('xss', n, v0, 'html', { built: true })
      if (is(/^(res|response|reply)(\.status\(\d+\))?\.(send|write|end)$/) && !v0.container) flag('xss', n, v0, 'html')
    }
    if (language === 'java' && is(/(getWriter\(\)|^out|^writer|^pw)\.(print(ln|f)?|write|append)$/i)) flag('xss', n, union(as.map(a => value(a.node))), 'html')
    if (language === 'php' && is(/^(printf|vprintf|print_r)$/)) flag('xss', n, union(as.map(a => value(a.node))), 'html')
    // Ficheros
    if ((language === 'python' && is(/^(open|io\.open|codecs\.open|send_file|FileResponse|os\.(open|remove|unlink|rmdir|listdir|makedirs|rename)|shutil\.\w+)$/))
      || (language === 'javascript' && is(/(^|\.)((readFile|writeFile|appendFile|unlink|readdir|rm|rmdir|stat)(Sync)?|createReadStream|createWriteStream|sendFile|download)$/) && !/\broot\s*[:,}]/.test(all))
      || (language === 'java' && is(/^new(java\.io\.)?(File|FileInputStream|FileReader|FileOutputStream|FileWriter|RandomAccessFile)$|^(Paths\.get|Path\.of)$/))
      || (language === 'php' && is(/^(file_get_contents|fopen|readfile|file|unlink|file_put_contents|copy|rename|opendir|scandir)$/))) flag('path', n, language === 'java' ? union(as.map(a => value(a.node))) : v0, 'path')
    if (language === 'python' && method === 'save' && value(recv).parts.some(p => p.tainted)) flag('path', n, v0, 'path')
    if (language === 'php' && full === 'move_uploaded_file') flag('path', n, value(arg(1)), 'path')
    // Peticiones y redirecciones
    if ((language === 'python' && is(/^((requests|httpx|session)\.(get|post|put|patch|delete|head|request)|(urllib\.request\.)?urlopen|urllib2?\.urlopen)$/)) || (language === 'javascript' && is(/^(fetch|got|needle|https?\.(get|request)|axios(\.\w+)?)$/))
      || (language === 'java' && is(/^new(java\.net\.)?URL$|^URI\.create$/)) || (language === 'php' && full === 'curl_init')) url('ssrf', full === 'requests.request' ? arg(1) : arg(0))
    if (language === 'php' && full === 'curl_setopt' && /CURLOPT_URL\b/.test(all)) url('ssrf', arg(2))
    if ((language === 'python' && is(/^(redirect|HttpResponseRedirect|RedirectResponse)$/)) || (language === 'javascript' && is(/^(res|response|reply)\.redirect$|location\.(assign|replace)$/)) || (language === 'java' && method === 'sendRedirect')) url('redirect', as.at(-1)?.node)
    if (language === 'php' && full === 'header' && /^location:/i.test(v0.text)) { if (!/^location:\s*(\/[^/]|https?:\/\/[^/]+\/)/i.test(v0.lead ?? v0.text)) flag('redirect', n, v0, 'url') }
    // Configuración y criptografía
    const harmless = kw('usedforsecurity') && text(kw('usedforsecurity')) === 'False'
    if (language === 'python' && kw('debug') && text(kw('debug')) === 'True') report('debug', kw('debug'))
    if (language === 'php' && full === 'ini_set' && /display_errors/.test(all) && /['"]?(1|on|true)['"]?\s*\)$/i.test(all)) report('debug', n)
    if (kw('verify') && text(kw('verify')) === 'False') report('tls', kw('verify'))
    if (language === 'php' && /CURLOPT_SSL_VERIFY(PEER|HOST),(false|0)/i.test(flat(n)) && full === 'curl_setopt') report('tls', n)
    if (!harmless && (is(/^(hashlib\.)?(md5|sha1)$/) || (is(/(^|\.)(createHash|getInstance|hash|new)$/) && arg(0) && STRINGS.has(arg(0).name) && /^['"](md5|sha-?1)['"]$/i.test(text(arg(0)))))) {
      report('hash', n, /passw|pwd|contrase/i.test(at(n).code) ? {} : { severity: 'BAJO', certain: false })
    }
    if (is(/^(jwt|jsonwebtoken)\.(sign|verify|encode|decode)$/)) secret('secret', arg(1))
    for (const a of as) if (a.name) secret(a.name, a.node)
    if (language === 'php' && full === 'define' && arg(0)) secret(text(arg(0)).replace(/['"]/g, ''), arg(1))
    if (method === 'append' && recv && NAMES.has(recv.name)) store(flat(recv), { ...v0, built: language === 'java' && !!(v0.text || lookup(flat(recv))?.text) }, n, { merge: true })
  }

  function secret(name, node) {
    if (!node || !['String', 'StringLiteral', 'TemplateString'].includes(node.name) || value(node).parts.length) return
    const val = text(node).replace(/^\w{0,2}["'`]+|["'`]+$/g, '')
    if (!SECRET_NAME.test(name) || NOT_SECRET_NAME.test(name) || val.length < 6 || /\s|^https?:\/\/[^@]*$|^[A-Z][A-Z_]+$/.test(val) || PLACEHOLDER.test(val) || val.toLowerCase() === name.toLowerCase().replace(/^\$/, '')) return
    report('secret', node, { mask: val })
  }

  function assign(target, valNode, node, val, opts) {
    const name = flat(target).replace(/^\(|\)$/g, '')
    store(name, val, node, opts)
    if (!valNode) return
    secret(name.split('.').at(-1), valNode)
    const f = flat(valNode)
    if (SECRET_NAME.test(name) && /(^|[^\w.])(Math\.random\(|random\.(random|randint|choice|choices|getrandbits|randrange)\(|(mt_)?rand\(|uniqid\(|newRandom\()/.test(f)) report('random', valNode)
    if (language === 'python' && /^DEBUG$|^app\.debug$/.test(name) && text(valNode) === 'True') report('debug', node)
    if (language === 'javascript') {
      if (/\.(innerHTML|outerHTML)$/.test(name)) flag('xss', node, val, 'html', { built: true })
      if (/(^|\.)location(\.href)?$/.test(name) && !/^(\/[^/]|https?:\/\/[^/]+\/)/.test(val.lead ?? '')) flag('redirect', node, val, 'url')
    }
  }

  function bindPattern(pattern, valNode, val, node) {
    for (const p of kids(pattern)) {
      if (p.name !== 'PatternProperty') { if (p.name === 'VariableDefinition') store(text(p), val, node, { declare: true }); continue }
      const cs = kids(p), names = cs.filter(c => c.name === 'VariableDefinition')
      const direct = valNode && SOURCES.javascript.test(`${flat(valNode)}.${text(cs[0])}`)
      for (const d of names) store(text(d), direct ? source(node) : val, node, { declare: true })
      for (const sub of cs.filter(c => /Pattern$/.test(c.name))) bindPattern(sub, null, direct ? source(node) : val, node)
    }
  }

  // ── Recorrido ───────────────────────────────────────
  function enter(fn) {
    scope = { vars: new Map(), parent: scope, route: null }
    const deco = language === 'python' && fn.parent?.name === 'DecoratedStatement' ? kids(fn.parent).filter(c => c.name === 'Decorator').map(flat).find(d => /\.(route|get|post|put|patch|delete|websocket)\(/.test(d)) : null
    if (deco) scope.route = deco
    const list = kids(fn).find(c => /^(ParamList|FormalParameters)$/.test(c.name))
    if (!list) return
    const params = kids(list)
    params.forEach((p, i) => {
      const declare = { declare: true }
      if (p.name === 'FormalParameter') {
        const d = kids(p).find(c => c.name === 'Definition')
        const user = /@(RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|QueryParam|PathParam|FormParam)\b/.test(text(p)) 
        const safe = /\b(int|long|Integer|Long|boolean|Boolean|float|double|UUID)\s+\w+$/.test(text(p))
        if (d) store(text(d), safe ? FIXED : user ? source(p) : unknown(p), p, declare)
      } else if (p.name === 'Parameter') { const v = kids(p).find(c => c.name === 'VariableName'); if (v) store(text(v), /^\??(int|float|bool)\b/.test(text(p)) ? FIXED : unknown(p), p, declare) }
      else if (p.name === 'VariableDefinition') store(text(p), unknown(p), p, declare)
      else if (p.name === 'ObjectPattern') bindPattern(p, null, unknown(p), p)
      else if (p.name === 'VariableName') {
        if (params[i - 1]?.name === 'AssignOp') return // valor por defecto
        const type = params[i + 1]?.name === 'TypeDef' ? text(params[i + 1]) : ''
        const plain = !/^(self|cls|request|db|session)$/.test(text(p))
        store(text(p), /\b(int|float|bool|UUID)\b/.test(type) ? FIXED : deco && plain && (!type || /\b(str|Query|Path|Form|Body|Header|Cookie)\b/.test(type)) ? source(p) : unknown(p), p, declare)
      }
    })
  }

  function visit(n) {
    const isFn = FUNCTIONS.has(n.name), branch = BRANCHES.test(n.name), outer = scope, outerBranches = branches
    if (isFn) { enter(n); branches = 0 }
    if (branch) branches++
    if (/^(ForStatement|EnhancedForStatement|ForeachStatement)$/.test(n.name)) loop(n)

    for (const c of kids(n)) visit(c) // primero lo de dentro: así `q = f(q)` se evalúa antes de guardar

    statement(n)
    if (CALLS.has(n.name)) checkCall(n)
    if (isFn) { scope = outer; branches = outerBranches }
    if (branch) branches--
  }

  function loop(n) {
    const spec = kids(n).find(c => /Spec$/.test(c.name)) ?? n, cs = kids(spec)
    const cut = cs.findIndex(c => ['in', 'of', 'as', ':'].includes(c.name))
    if (cut < 1) return
    const php = cs[cut].name === 'as', list = value(php ? cs[cut - 1] : cs[cut + 1])
    const targets = php ? (cs[cut + 1].name === 'Pair' ? kids(cs[cut + 1]) : [cs[cut + 1]]) : cs.slice(0, cut)
    for (const v of targets) if (NAMES.has(v.name)) store(flat(v), { parts: list.parts.length ? list.parts : list.container ? [] : unknown(n).parts, built: false, text: '' }, n, { declare: true })
  }

  function statement(n) {
    const cs = kids(n)
    switch (n.name) {
      case 'AssignStatement': {
        const ops = cs.map((c, i) => (c.name === 'AssignOp' ? i : -1)).filter(i => i >= 0)
        if (!ops.length) return
        const pick = list => list.filter(c => c.name !== ',' && c.name !== 'TypeDef')
        const vals = pick(cs.slice(ops.at(-1) + 1))
        ops.forEach((end, k) => {
          const targets = pick(cs.slice(k ? ops[k - 1] + 1 : 0, end)).flatMap(t => (t.name === 'TupleExpression' ? kids(t).filter(c => !/^[(),]$/.test(c.name)) : [t]))
          targets.forEach((t, i) => { const v = targets.length === vals.length ? vals[i] : null; assign(t, v, n, v ? value(v) : union(vals.map(value), { built: false })) })
        })
        return
      }
      case 'VariableDeclaration':
        cs.forEach((c, i) => {
          if (c.name !== 'Equals') return
          const v = cs[i + 1], left = cs[i - 1].name === 'TypeAnnotation' ? cs[i - 2] : cs[i - 1]
          if (/Pattern$/.test(left.name)) bindPattern(left, v, value(v), n)
          else assign(left, v, n, value(v), { declare: true })
        })
        return
      case 'VariableDeclarator': case 'PropertyDeclaration': {
        const i = cs.findIndex(c => c.name === 'AssignOp' || c.name === 'Equals')
        if (i > 0) assign(cs[i - 1].name === 'TypeAnnotation' ? cs[i - 2] : cs[i - 1], cs[i + 1], n, value(cs[i + 1]), { declare: true })
        return
      }
      case 'AssignmentExpression': case 'UpdateStatement': case 'UpdateExpression': {
        if (cs.length < 3) return
        const compound = text(cs[1]) !== '=', v = value(cs.at(-1))
        if (compound) { const old = lookup(flat(cs[0])); assign(cs[0], null, n, { ...v, built: v.built || !!(v.text || old?.text) }, { merge: true }); if (/\.(innerHTML|outerHTML)$/.test(flat(cs[0]))) flag('xss', n, v, 'html', { built: true }) }
        else assign(cs[0], cs.at(-1), n, v)
        return
      }
      case 'ReturnStatement': {
        const v = cs[1] && cs[1].name !== ';' ? value(cs[1]) : FIXED
        let s = scope; while (s && !s.route) s = s.parent
        if (language !== 'python' || !s || v.container) return
        if (/<\w/.test(v.text)) flag('xss', n, v, 'html', { built: true })
        else if (/\.route\(/.test(s.route) && (v.built || !CALLS.has(cs[1].name) || SOURCES.python.test(flat(cs[1])))) flag('xss', n, v, 'html')
        return
      }
      case 'ExpressionStatement': // <?= $x ?>
        if (language === 'php' && n.prevSibling?.name === 'TextInterpolation' && text(n.prevSibling).endsWith('<?=')) flag('xss', n, value(cs[0]), 'html')
        return
      case 'EchoStatement': case 'PrintIntrinsic': return flag('xss', n, union(cs.slice(1).map(value)), 'html')
      case 'IncludeExpression': case 'RequireExpression': return flag('path', n, value(cs.at(-1)), 'none')
      case 'ShellExpression': return flag('cmd', n, value(n), 'cmd', { built: true })
      case 'Pair': if (cs.length === 3) secret(text(cs[0]).replace(/['"]/g, ''), cs[2]); return
      case 'Property': {
        if (cs[1]?.name !== ':') return
        const key = text(cs[0]).replace(/['"]/g, '')
        if (key === '__html') flag('xss', n, value(cs[2]), 'html', { built: true })
        if (key === 'rejectUnauthorized' && text(cs[2]) === 'false') report('tls', n)
        return secret(key, cs[2])
      }
      case 'DictionaryExpression':
        cs.forEach((c, i) => { if (c.name === ':' && STRINGS.has(cs[i - 1].name)) secret(text(cs[i - 1]).replace(/['"]/g, ''), cs[i + 1]) })
        return
      case 'BinaryExpression':
        if (/^(==|===|!=|!==)$/.test(text(cs[1])) && (NAMES.has(cs[0].name) || MEMBERS.has(cs[0].name))) secret(flat(cs[0]).split('.').at(-1), cs[2])
        return
      default:
        if (STRINGS.has(n.name) && n.parent?.name !== 'ExpressionStatement') { const m = text(n).match(KNOWN_TOKEN); if (m && !/:\/\/(user|usuario|username):(pass|password|contraseña)@/i.test(m[0])) report('secret', n, { mask: m[0] }) }
    }
  }

  visit(parser.parse(code).topNode)
  return [...found.values()].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || a.line - b.line)
}
