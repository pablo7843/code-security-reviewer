// Código vulnerable a propósito, con algún trozo correcto para que se vea que no lo marca
export const EXAMPLES = {
  python: `from flask import Flask, request
import os, sqlite3, subprocess

app = Flask(__name__)
SECRET_TOKEN = "gh_pat_11ABCDEF1234567890"

@app.route('/search')
def search():
    username = request.args.get('user')
    conn = sqlite3.connect('users.db')
    query = "SELECT * FROM users WHERE name = '" + username + "'"
    rows = conn.execute(query).fetchall()
    return f"<h1>Resultados para {username}</h1>"

@app.route('/files')
def files():
    filename = request.args.get('name')
    return open(os.path.join('/var/app/', filename)).read()

@app.route('/ping')
def ping():
    host = request.args['host']
    return subprocess.check_output(f"ping -c 1 {host}", shell=True)

# Esto está bien: el dato viaja aparte
@app.route('/user')
def user():
    conn = sqlite3.connect('users.db')
    return str(conn.execute('SELECT * FROM users WHERE id = ?', (request.args['id'],)).fetchone())

app.run(debug=True)
`,
  javascript: `const express = require('express')
const { exec } = require('child_process')
const app = express()

const dbPassword = 'Tr0ub4dor&3'

app.get('/user/:id', async (req, res) => {
  const { id } = req.params
  const user = await db.query(\`SELECT * FROM users WHERE id = \${id}\`)
  res.send('<h1>' + req.query.name + '</h1>')
})

app.get('/lookup', (req, res) => {
  exec('nslookup ' + req.query.host, (err, out) => res.json({ out }))
})

app.get('/go', (req, res) => res.redirect(req.query.next))

// Esto está bien: es un número
app.get('/order/:id', async (req, res) => {
  const id = Number(req.params.id)
  res.json(await db.query(\`SELECT * FROM orders WHERE id = \${id}\`))
})
`,
  java: `@RestController
class UserController {
    private static final String DB_PASSWORD = "Tr0ub4dor&3";

    @GetMapping("/users")
    public List<User> find(@RequestParam String name) throws Exception {
        String sql = "SELECT * FROM users WHERE name = '" + name + "'";
        return map(connection.createStatement().executeQuery(sql));
    }

    @GetMapping("/file")
    public byte[] file(HttpServletRequest request) throws Exception {
        String path = request.getParameter("path");
        return Files.readAllBytes(Paths.get("/data/" + path));
    }

    // Esto está bien: consulta parametrizada
    @GetMapping("/user")
    public User one(@RequestParam String id) throws Exception {
        PreparedStatement st = connection.prepareStatement("SELECT * FROM users WHERE id = ?");
        st.setString(1, id);
        return map(st.executeQuery()).get(0);
    }
}
`,
  php: `<?php
$password = 'Tr0ub4dor&3';
$db = new mysqli('localhost', 'app', $password, 'shop');

$name = $_GET['name'];
$rows = $db->query("SELECT * FROM users WHERE name = '$name'");

echo "<h1>Hola $name</h1>";

include $_GET['page'] . '.php';

system('ping -c 1 ' . $_POST['host']);

// Esto está bien: se escapa antes de mostrarlo
echo '<p>' . htmlspecialchars($_GET['comment']) . '</p>';
`,
}
