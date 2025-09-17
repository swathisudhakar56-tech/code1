# very_vulnerable_app.py
# >>> DANGEROUS: run only in isolated test environment <<<
# Example: create an isolated VM/container, block network, then:
# python3 -m venv venv && . venv/bin/activate
# pip install flask pyyaml requests
# FLASK_APP=very_vulnerable_app.py flask run --port=5002

from flask import Flask, request, session, redirect, url_for, send_file, jsonify
import sqlite3
import os
import subprocess
import pickle
import yaml
import requests

app = Flask(__name__)

# -------------------------
# 1) INSECURE: hardcoded, predictable secret and credentials
# -------------------------
app.secret_key = "hardcoded-secret"   # easy to guess -> session forging
HARDCODED_ADMIN = {"username": "admin", "password": "admin"}  # credentials in code

DATABASE = "vuln.db"

# -------------------------
# 2) DB init with weak storage (plaintext passwords) and no prepared statements used later
# -------------------------
def init_db():
    db = sqlite3.connect(DATABASE)
    cur = db.cursor()
    cur.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT)")
    try:
        cur.execute("INSERT INTO users(username, password) VALUES (?, ?)", ("bob", "bobpassword"))
        cur.execute("INSERT INTO users(username, password) VALUES (?, ?)", ("alice", "alicepassword"))
    except sqlite3.IntegrityError:
        pass
    db.commit()
    db.close()

init_db()

# -------------------------
# 3) DEBUG mode and permissive CORS (demonstration)
# -------------------------
@app.after_request
def add_cors(response):
    # INSECURE: opens API to any origin
    response.headers['Access-Control-Allow-Origin'] = '*'
    return response

# -------------------------
# 4) Vulnerable login that stores plaintext password in session
# -------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        # INSECURE: checks using naive SQL later, but here just store
        if u == HARDCODED_ADMIN["username"] and p == HARDCODED_ADMIN["password"]:
            session['user'] = u
            session['pwd'] = p  # insecure: storing plaintext password in session
            return "Admin logged in"
        return "Bad login", 401
    return """
      <form method="post">
        <input name="username"/><input name="password" type="password"/>
        <button>Login</button>
      </form>
    """

# -------------------------
# 5) SQL Injection: concatenated SQL using untrusted input
# -------------------------
@app.route("/search")
def search():
    q = request.args.get("q", "")
    db = sqlite3.connect(DATABASE)
    cur = db.cursor()
    # DANGEROUS: direct string interpolation -> SQLi
    sql = "SELECT id, username FROM users WHERE username LIKE '%{}%'".format(q)
    try:
        cur.execute(sql)
        rows = cur.fetchall()
        return jsonify(rows)
    except Exception as e:
        return str(e), 500

# -------------------------
# 6) OS Command Injection: untrusted input used directly in shell
# -------------------------
@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # DANGEROUS: uses shell=True via subprocess.getoutput (shell expands)
    result = subprocess.getoutput("ping -c 1 {}".format(host))
    return "<pre>{}</pre>".format(result)

# -------------------------
# 7) eval on user input (code injection)
# -------------------------
@app.route("/calc", methods=["GET", "POST"])
def calc():
    if request.method == "POST":
        expr = request.form.get("expr", "")
        # DANGEROUS: eval of user expression -> arbitrary code execution
        try:
            res = eval(expr)
            return f"Result: {res}"
        except Exception as e:
            return f"Error: {e}", 400
    return '<form method="post"><input name="expr"/><button>Eval</button></form>'

# -------------------------
# 8) Insecure File Upload + Path Traversal + Unsafe write
# -------------------------
UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

@app.route("/upload", methods=["GET", "POST"])
def upload():
    if request.method == "POST":
        f = request.files.get("file")
        filename = request.form.get("filename", f.filename if f else "uploaded.txt")
        # DANGEROUS: no sanitization, allows path traversal ../../
        save_path = os.path.join(UPLOAD_FOLDER, filename)
        f.save(save_path)
        return f"Saved to {save_path}"
    return """
      <form method="post" enctype="multipart/form-data">
        <input type="file" name="file"/><input name="filename"/>
        <button>Upload</button>
      </form>
    """

# -------------------------
# 9) Insecure Deserialization: pickle.loads on user-supplied data
# -------------------------
@app.route("/deserialize", methods=["POST"])
def deserialize():
    data = request.data
    # DANGEROUS: unpickling untrusted data -> remote code execution
    try:
        obj = pickle.loads(data)
        return f"Loaded object: {type(obj)}"
    except Exception as e:
        return f"Deserialization error: {e}", 400

# -------------------------
# 10) YAML parsing of user content that may include tags/constructors (unsafe_load)
# -------------------------
@app.route("/yaml", methods=["POST"])
def yaml_load():
    body = request.data.decode('utf-8')
    # DANGEROUS: yaml.unsafe_load can execute constructors
    try:
        obj = yaml.unsafe_load(body)
        return f"YAML loaded: {type(obj)}"
    except Exception as e:
        return f"YAML error: {e}", 400

# -------------------------
# 11) SSRF: server fetches arbitrary URLs
# -------------------------
@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    if not url:
        return "Provide ?url="
    # DANGEROUS: no validation, could access internal services/metadata
    try:
        r = requests.get(url, timeout=3)
        return r.text[:1000]
    except Exception as e:
        return f"Fetch error: {e}", 500

# -------------------------
# 12) Insecure file download exposing local files (path traversal)
# -------------------------
@app.route("/getfile")
def getfile():
    path = request.args.get("path", "")
    if not path:
        return "Provide path"
    # DANGEROUS: sends any file path given by user
    return send_file(path)

# -------------------------
# 13) Admin functionality that trusts session role set by client
# -------------------------
@app.route("/make_admin")
def make_admin():
    # DANGEROUS: trusts the presence of session['user'] only
    if 'user' not in session:
        return "Login first", 401
    # escalate privileges with no verification
    session['is_admin'] = True
    return "You are admin now (insecure demo)."

if __name__ == "__main__":
    # DEBUG True is unsafe: provides debugger with code execution
    app.run(port=5002, debug=True)
