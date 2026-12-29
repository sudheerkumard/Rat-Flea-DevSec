# Fixture for engine/ratflea_engine/rules/sast/python.yaml (opengrep --test). Not executed.
import os
import pickle
import sqlite3
import subprocess

import flask
import jwt
import requests
import yaml
from flask import Flask, redirect, render_template_string, request

app = Flask(__name__)


@app.route("/user")
def user():
    uid = request.args.get("id")
    db = sqlite3.connect("x.db")
    # ruleid: ratflea.python.sql-injection
    db.execute("SELECT * FROM users WHERE id = " + uid)
    # ruleid: ratflea.python.sql-injection
    db.execute(f"SELECT * FROM users WHERE id = {uid}")
    # ok: ratflea.python.sql-injection
    db.execute("SELECT * FROM users WHERE id = ?", (uid,))
    # ok: ratflea.python.sql-injection
    db.execute("SELECT * FROM users WHERE id = %d" % int(uid))
    return flask.jsonify(ok=True)


@app.route("/ping")
def ping():
    host = request.args["host"]
    # ruleid: ratflea.python.command-injection
    os.system("ping -c 1 " + host)
    # ruleid: ratflea.python.command-injection
    subprocess.run("ping " + host, shell=True)
    # ok: ratflea.python.command-injection
    subprocess.run(["ping", "-c", "1", host])
    return flask.jsonify(ok=True)


@app.route("/calc")
def calc():
    expr = request.form["expr"]
    # ruleid: ratflea.python.code-injection
    return str(eval(expr))


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    # ruleid: ratflea.python.template-injection
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/file")
def read_file():
    name = request.args.get("name")
    # ruleid: ratflea.python.path-traversal
    with open("/srv/files/" + name) as fh:
        data = fh.read()
    # ok: ratflea.python.path-traversal
    with open(os.path.join("/srv/files", os.path.basename(name))) as fh:
        data += fh.read()
    return flask.jsonify(data=data)


@app.route("/fetch")
def fetch():
    url = request.args.get("url")
    # ruleid: ratflea.python.ssrf
    r = requests.get(url, timeout=5)
    # ok: ratflea.python.ssrf
    requests.get("https://api.example.com/status", timeout=5)
    return flask.jsonify(status=r.status_code)


@app.route("/go")
def go():
    # ruleid: ratflea.python.open-redirect
    return redirect(request.args.get("next"))


@app.route("/greet")
def greet():
    who = request.args.get("who")
    # ruleid: ratflea.python.xss
    return "<p>Hi " + who + "</p>"


@app.route("/load", methods=["POST"])
def load():
    # ruleid: ratflea.python.insecure-deserialisation
    obj = pickle.loads(request.data)
    # ruleid: ratflea.python.insecure-deserialisation
    cfg = yaml.load(request.data)
    # ok: ratflea.python.insecure-deserialisation
    cfg2 = yaml.safe_load(request.data)
    return flask.jsonify(a=str(obj), b=str(cfg), c=str(cfg2))


def tls():
    # ruleid: ratflea.python.tls-verification-disabled
    requests.get("https://internal.example.com", verify=False)
    # ok: ratflea.python.tls-verification-disabled
    requests.get("https://internal.example.com", verify="/etc/ssl/ca.pem")


def token(t, key):
    # ruleid: ratflea.python.jwt-unverified
    jwt.decode(t, options={"verify_signature": False})
    # ok: ratflea.python.jwt-unverified
    return jwt.decode(t, key, algorithms=["RS256"])


def store_password(password):
    import hashlib
    # ruleid: ratflea.python.weak-password-hash
    return hashlib.md5(password.encode()).hexdigest()


# ruleid: ratflea.python.flask-secret-hardcoded
app.secret_key = "s3cr3t-dev-key"
