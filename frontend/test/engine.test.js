// node --test — el motor contra código vulnerable y contra código correcto
import { test } from 'node:test'
import assert from 'node:assert'
import { analyze } from '../src/engine/analyze.js'
import { RULES } from '../src/engine/rules.js'

const hit = (language, code) => analyze(code, language).map(f => f.rule).sort()
const route = body => `@app.route('/x/<n>')\ndef f(n):\n    ${body.replaceAll('\n', '\n    ')}`
const jroute = body => `app.get('/x', (req, res) => { ${body} })`
const jm = (body, params = 'HttpServletRequest request') => `class A { void f(${params}) { ${body} } }`

const BAD = {
  python: [
    ['sql', `cur.execute(f"SELECT * FROM u WHERE n = '{request.args['n']}'")`],
    ['sql', `n = request.form.get('n')\nq = "SELECT * FROM u WHERE n = '" + n + "'"\nq += " LIMIT 1"\ncur.execute(q)`],
    ['sql', `n = input()\ncur.execute("SELECT * FROM u WHERE n = '%s'" % n)`],
    ['sql', `n = input()\ncur.execute("SELECT * FROM u WHERE n = '{}'".format(n))`],
    ['sql', `def f(name):\n    cur.execute("SELECT * FROM u WHERE n = '" + name + "'")`],
    ['sql', `n = request.args['n']\nif n:\n    n = n.strip()\ndb.session.execute(text(f"SELECT * FROM u WHERE n = '{n}'"))`],
    ['cmd', `subprocess.run(f"ping {request.args['ip']}", shell=True)`],
    ['cmd', `ip = sys.argv[1]\nos.system("ping " + ip)`],
    ['code', `eval(request.args["x"])`],
    ['deser', `pickle.loads(request.data)`],
    ['deser', `yaml.load(request.data)`],
    ['ssti', `render_template_string("Hola " + request.args["n"])`],
    ['path', `open(os.path.join('/var/app', request.args.get('f'))).read()`],
    ['ssrf', `requests.get(request.args['url'])`],
    ['redirect', `redirect(request.args.get('next'))`],
    ['xss', route(`return "<h1>" + n + "</h1>"`)],
    ['xss', route(`return f"Hola {n}"`)],
    ['path', route(`return send_file(n)`)],
    ['debug', `app.run(debug=True)`],
    ['tls', `requests.get('https://a.com', verify=False)`],
    ['hash', `h = hashlib.md5(password.encode()).hexdigest()`],
    ['random', `token = str(random.randint(0, 9999))`],
    ['secret', `DB_PASSWORD = "hunter2hunter"`],
    ['secret', `connect(host="db", password="hunter2hunter")`],
    ['secret', `cfg = {"api_key": "a8f5f167f44f4964"}`],
    ['secret', `x = "AKIAIOSFODNN7ABCDEFG"`],
    ['secret', `engine("postgres://app:s3cr3tpw@db/app")`],
  ],
  javascript: [
    ['sql', jroute('db.query(`SELECT * FROM u WHERE n = ${req.query.n}`)')],
    ['sql', jroute(`const { id } = req.params; const q = "SELECT * FROM u WHERE id = " + id; pool.query(q, cb)`)],
    ['sql', jroute(`const { body } = req; db.all("SELECT * FROM u WHERE id = " + body.id)`)],
    ['cmd', jroute('exec(`ping ${req.query.ip}`)')],
    ['cmd', jroute(`const { ip } = req.body; child_process.execSync("ping " + ip)`)],
    ['code', jroute(`eval(req.body.x)`)],
    ['code', `new Function('return ' + location.hash.slice(1))()`],
    ['xss', `el.innerHTML = "<b>" + location.hash`],
    ['xss', 'function f(name) { el.innerHTML = `<b>${name}</b>` }'],
    ['xss', jroute(`res.send("<h1>" + req.query.n + "</h1>")`)],
    ['xss', `const A = ({ html }) => <div dangerouslySetInnerHTML={{ __html: "<b>" + html }} />`],
    ['path', jroute(`fs.readFile("/var/" + req.query.f, cb)`)],
    ['path', jroute(`res.sendFile(path.join(__dirname, req.params.f))`)],
    ['ssrf', jroute(`fetch(req.query.url)`)],
    ['redirect', jroute(`res.redirect(req.query.next)`)],
    ['tls', `https.request({ rejectUnauthorized: false })`],
    ['random', `const token = Math.random().toString(36)`],
    ['hash', `crypto.createHash('md5').update(password)`],
    ['secret', `const cfg = { apiKey: 'a8f5f167f44f4964' }`],
  ],
  java: [
    ['sql', jm(`String n = request.getParameter("n"); st.executeQuery("SELECT * FROM u WHERE n = '" + n + "'");`)],
    ['sql', jm(`StringBuilder sb = new StringBuilder("SELECT * FROM u WHERE n = "); sb.append(request.getParameter("n")); st.executeQuery(sb.toString());`)],
    ['sql', jm(`jdbcTemplate.queryForList("SELECT * FROM u WHERE n = " + n);`, '@RequestParam String n')],
    ['sql', jm(`st.executeQuery(String.format("SELECT * FROM u WHERE n = '%s'", request.getParameter("n")));`)],
    ['cmd', jm(`Runtime.getRuntime().exec("ping " + request.getParameter("ip"));`)],
    ['cmd', jm(`new ProcessBuilder("sh", "-c", "ping " + ip).start();`, '@PathVariable String ip')],
    ['path', jm(`new File("/var/" + request.getParameter("f"));`)],
    ['xss', jm(`response.getWriter().println("<h1>" + request.getParameter("n"));`)],
    ['deser', jm(`new ObjectInputStream(request.getInputStream()).readObject();`)],
    ['redirect', jm(`response.sendRedirect(request.getParameter("u"));`)],
    ['hash', jm(`MessageDigest.getInstance("MD5").digest(password.getBytes());`)],
    ['secret', `class A { static final String DB_PASSWORD = "hunter2hunter"; }`],
  ],
  php: [
    ['sql', `mysqli_query($c, "SELECT * FROM u WHERE n = '" . $_GET["n"] . "'");`],
    ['sql', `$n = $_POST['n']; $db->query("SELECT * FROM u WHERE n = '$n'");`],
    ['sql', `$q = "SELECT * FROM u WHERE n = "; $q .= $_GET['n']; $pdo->query($q);`],
    ['cmd', `system("ping " . $_GET['ip']);`],
    ['cmd', '$ip = $_GET["ip"]; $o = `ping $ip`;'],
    ['code', `eval($_POST['c']);`],
    ['xss', `echo "<h1>" . $_GET['n'];`],
    ['xss', `<html><?php echo $_GET['n']; ?></html>`],
    ['xss', `<html><?= $_GET['n'] ?></html>`],
    ['path', `include $_GET['page'];`],
    ['deser', `unserialize($_COOKIE['u']);`],
    ['redirect', `header("Location: " . $_GET['u']);`],
    ['hash', `$h = md5($password);`],
    ['secret', `define('DB_PASS', 'hunter2hunter');`],
  ],
}
// Variantes escritas después del motor, para ver qué se le escapaba
const MORE = [
['python','sql',`class V(View):\n  def get(self, request):\n    uid = request.GET.get("id")\n    with connection.cursor() as c:\n      c.execute("SELECT * FROM a WHERE id = %s" % uid)`],
['python','sql',`User.objects.raw("SELECT * FROM u WHERE n = '%s'" % request.GET["n"])`],
['python','sql',`data = request.get_json()\nname = data["name"]\nsql = f"""\nSELECT * FROM u\nWHERE n = '{name}'\n"""\nconn.execute(sql)`],
['python','sql',`parts = ["SELECT * FROM u WHERE n = '", request.args["n"], "'"]\ncur.execute("".join(parts))`],
['python','sql',`@app.get("/i")\nasync def i(q: str):\n    return await db.fetch_all(f"SELECT * FROM i WHERE n = '{q}'")`],
['python','cmd',`host = request.args.get("h") or "localhost"\nsubprocess.check_output("nslookup " + host, shell=True)`],
['python','cmd',`cmd = request.args["c"]\nos.popen(cmd).read()`],
['python','path',`f = request.files["f"]\nf.save(os.path.join("/up", f.filename))`],
['python','path',`with open("/data/" + request.args["f"]) as fh:\n    x = fh.read()`],
['python','xss',`@app.route("/")\ndef a():\n    n = request.args.get("n", "")\n    return "<p>%s</p>" % n`],
['python','xss',`@app.route("/")\ndef a():\n    html = "<p>"\n    html += request.args["n"]\n    return html`],
['python','ssrf',`u = request.json["url"]\nr = httpx.get(f"http://{u}/x")`],
['python','secret',`app.config["SECRET_KEY"] = "a8f5f167f44f"`],
['python','debug',`app.debug = True`],
['python','deser',`obj = pickle.loads(base64.b64decode(request.cookies["s"]))`],
['javascript','sql','const getUser = async (req, res) => { const { email } = req.body; const r = await prisma.$queryRawUnsafe(`SELECT * FROM u WHERE e = "${email}"`) }'],
['javascript','sql','app.post("/", function (request, response) { connection.query("SELECT * FROM u WHERE n = \'" + request.body.n + "\'", cb) })'],
['javascript','sql','router.get("/:id", async ({ params }, res) => { await client.query(`DELETE FROM u WHERE id = ${params.id}`) })'],
['javascript','cmd','const { exec } = require("child_process"); app.get("/", (req, res) => { const cmd = ["ls", req.query.d].join(" "); exec(cmd) })'],
['javascript','xss','const p = new URLSearchParams(location.search); document.getElementById("a").innerHTML = p.get("n")'],
['javascript','xss','$("#a").html(location.hash)'],
['javascript','xss','fetch("/u").then(r => r.json()).then(u => { list.innerHTML += `<li>${u.name}</li>` })'],
['javascript','xss','app.get("/", (req, res) => { res.status(400).send(`No existe ${req.query.id}`) })'],
['javascript','path','app.get("/", async (req, res) => { const f = path.join(dir, req.query.f); const d = await fs.promises.readFile(f) })'],
['javascript','ssrf','app.get("/", async (req, res) => { const { data } = await axios({ url: req.query.u }) })'],
['javascript','secret','const jwtSecret = "a8f5f167f44f"'],
['javascript','secret','jwt.sign(data, "a8f5f167f44f4964")'],
['javascript','redirect','window.location = new URLSearchParams(location.search).get("next")'],
['java','sql','class A { @GetMapping("/u") public List<U> f(@RequestParam("n") String n) { String q = "SELECT * FROM u WHERE n = \'" + n + "\'"; return em.createNativeQuery(q).getResultList(); } }'],
['java','sql','class A { void f(HttpServletRequest req) throws Exception { String id = req.getParameter("id"); Statement s = c.createStatement(); ResultSet r = s.executeQuery("SELECT * FROM u WHERE id=" + id); } }'],
['java','cmd','class A { void f(HttpServletRequest req) { String[] c = {"sh", "-c", "ping " + req.getParameter("h")}; Runtime.getRuntime().exec(c); } }'],
['java','path','class A { void f(HttpServletRequest req) { Files.readAllBytes(Paths.get("/a/" + req.getParameter("f"))); } }'],
['java','xss','class A { void f(HttpServletRequest req, HttpServletResponse r) { PrintWriter out = r.getWriter(); String n = req.getParameter("n"); out.println("<p>" + n); } }'],
['java','ssrf','class A { void f(HttpServletRequest req) { new URL(req.getParameter("u")).openStream(); } }'],
['php','sql','$id = $_GET["id"]; $sql = "SELECT * FROM u WHERE id = {$id}"; $r = mysqli_query($conn, $sql);'],
['php','sql','$n = trim($_POST["n"]); $s = sprintf("SELECT * FROM u WHERE n = \'%s\'", $n); $conn->query($s);'],
['php','xss','<?php $n = $_GET["n"]; ?>\n<p>Hola <?php echo $n; ?></p>'],
['php','xss','echo "<p>Hola {$_GET[\'n\']}</p>";'],
['php','path','$p = $_GET["p"] . ".php"; require_once($p);'],
['php','path','move_uploaded_file($_FILES["f"]["tmp_name"], "up/" . $_FILES["f"]["name"]);'],
['php','ssrf','$c = curl_init(); curl_setopt($c, CURLOPT_URL, $_GET["u"]);'],
['php','cmd','$o = shell_exec("ping " . $_REQUEST["ip"]);'],
]
for (const [language, rule, code] of MORE) BAD[language].push([rule, code])

const GOOD = {
  python: [
    `cur.execute("SELECT * FROM u WHERE n = ?", (request.args['n'],))`,
    `cur.execute("SELECT * FROM u WHERE n = ?", (a + b,))`,
    `n = int(request.args['n'])\ncur.execute(f"SELECT * FROM u WHERE id = {n}")`,
    `n = request.args.get('n', type=int)\ncur.execute(f"SELECT * FROM u LIMIT {n}")`,
    `TABLE = "users"\ncur.execute("SELECT * FROM " + TABLE)`,
    `ids = request.json\nmarks = ",".join(["?"] * len(ids))\ncur.execute(f"SELECT * FROM u WHERE id IN ({marks})", ids)`,
    `n = request.args['n']\nn = "fijo"\ncur.execute("SELECT * FROM u WHERE n = '" + n + "'")`,
    `subprocess.run(["ping", request.args["ip"]])`,
    `os.system("ping " + shlex.quote(request.args["ip"]))`,
    `os.system("ls -la")`,
    `# no pongas debug=True\napp.run(debug=False)`,
    `"""os.system(x) y debug=True en un texto"""`,
    `print("total: " + str(n))`,
    `password = os.environ["PASSWORD"]`,
    `password = "changeme_in_env"`,
    `password = getpass("Contraseña: ")`,
    `token_url = "https://a.com/oauth/token"`,
    `yaml.load(f, Loader=yaml.SafeLoader)`,
    `ast.literal_eval(request.args["x"])`,
    `eval("1 + 1")`,
    `open("/etc/hosts").read()`,
    `requests.get("https://api.a.com/u/" + request.args["id"])`,
    `hashlib.md5(data, usedforsecurity=False)`,
    `"""Ejemplo: https://app:s3cr3tpw@host/"""`,
    `return_value = redirect(url_for("home"))`,
    `n = random.randint(1, 6)`,
    route(`return f"<h1>{escape(n)}</h1>"`),
    route(`return render_template("a.html", n=n)`),
    route(`return jsonify({"n": n})`),
    route(`return send_from_directory("/var", n)`),
    `@app.route('/x/<n>')\ndef f(n: int):\n    cur.execute(f"SELECT * FROM u WHERE id = {n}")\n    return "ok"`,
    `def execute(q):\n    return q\nexecute("hola " + n)`,
  ],
  javascript: [
    jroute(`db.query("SELECT * FROM u WHERE n = $1", [req.query.n])`),
    jroute('sql`SELECT * FROM u WHERE n = ${req.query.n}`'),
    jroute('const id = Number(req.params.id); db.query(`SELECT * FROM u WHERE id = ${id}`)'),
    `const m = re.exec(a + b)`,
    `/x/.exec("a" + location.hash)`,
    `map.get("a" + req.query.n)`,
    `cache.delete("user:" + id)`,
    `el.textContent = "<b>" + location.hash`,
    `el.innerHTML = "<b>hola</b>"`,
    'el.innerHTML = `<b>${DOMPurify.sanitize(location.hash)}</b>`',
    jroute(`res.send({ n: req.query.n })`),
    jroute(`res.json(req.body)`),
    jroute(`execFile("ping", [req.query.ip])`),
    jroute(`res.sendFile(req.params.f, { root: "/var" })`),
    jroute(`res.redirect("/u/" + req.params.id)`),
    'fetch(`/api/u/${location.hash}`)',
    `const password = process.env.DB_PASSWORD`,
    `const labels = { password: "Contraseña nueva" }`,
    `<input type="password" name="password" />`,
    `setTimeout(() => f(location.hash), 10)`,
    `const r = Math.random()`,
    `fetch(location.pathname, { method: "HEAD" })`,
  ],
  java: [
    jm(`PreparedStatement p = c.prepareStatement("SELECT * FROM u WHERE n = ?"); p.setString(1, request.getParameter("n"));`),
    jm(`int id = Integer.parseInt(request.getParameter("id")); st.executeQuery("SELECT * FROM u WHERE id = " + id);`),
    jm(`st.executeQuery("SELECT * FROM u WHERE id = " + id);`, '@PathVariable int id'),
    jm(`System.out.println("total: " + n);`),
    jm(`new ProcessBuilder("ping", request.getParameter("ip")).start();`),
    jm(`String password = System.getenv("DB_PASSWORD");`),
  ],
  php: [
    `$st = $pdo->prepare('SELECT * FROM u WHERE n = ?'); $st->execute([$_GET['n']]);`,
    `$id = (int)$_GET['id']; $db->query("SELECT * FROM u WHERE id = $id");`,
    `$id = intval($_GET['id']); $db->query("SELECT * FROM u WHERE id = " . $id);`,
    `echo htmlspecialchars($_GET['n']);`,
    `system('ls ' . escapeshellarg($_GET['d']));`,
    `$pass = getenv('DB_PASS');`,
    `readfile('/var/' . basename($_GET['f']));`,
    `echo 'Hola $_GET';`,
  ],
}

for (const [language, cases] of Object.entries(BAD)) for (const [rule, code] of cases)
  test(`${language} ${rule}: ${code.slice(0, 60)}`, () => assert.ok(hit(language, code).includes(rule), `ha dado: ${hit(language, code)}\n${code}`))
for (const [language, cases] of Object.entries(GOOD)) for (const code of cases)
  test(`${language} correcto: ${code.slice(0, 60)}`, () => assert.deepEqual(hit(language, code), [], code))

test('dice por dónde entra el dato y por dónde pasa', () => {
  const [f] = analyze(`n = request.args['n']\nq = "SELECT * FROM u WHERE n = '" + n + "'"\ncur.execute(q)`, 'python')
  assert.deepEqual(f.trace.map(s => s.line), [1, 2, 3])
  assert.equal(f.severity, 'CRÍTICO')
})
test('si el origen es desconocido, baja la gravedad y lo dice', () => {
  const [f] = analyze(`def f(n):\n    cur.execute("SELECT * FROM u WHERE n = '" + n + "'")`, 'python')
  assert.deepEqual([f.severity, f.certain, f.trace.length], ['ALTO', false, 0])
})
test('una rama no borra lo que venía de fuera', () => {
  assert.deepEqual(hit('python', `n = request.args['n']\nif x:\n    n = "a"\nos.system("ping " + n)`), ['cmd'])
})
test('la credencial no sale entera en el resultado', () => {
  assert.ok(!JSON.stringify(analyze('API_KEY = "a8f5f167f44f4964"', 'python')).includes('a8f5f167f44f4964'))
})
test('aguanta código a medias y textos en los dos idiomas', () => {
  for (const l of ['python', 'javascript', 'java', 'php']) for (const c of ['', 'def (', 'a = = "', '}{)(', '<?php echo', 'x.', '=', 'const {', 'for (', '`${']) analyze(c, l)
  for (const r of Object.values(RULES)) for (const l of ['es', 'en']) assert.ok(Object.values(r.text[l]).every(Boolean))
})
