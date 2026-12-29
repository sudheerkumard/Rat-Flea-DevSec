# AI assistant service: LLM security benchmark (VULN lines must be reported, SAFE lines must not)
import json
import os
import subprocess

import joblib
from flask import request
from langchain.agents import load_tools
from langchain_experimental.tools import PythonREPLTool


def run_generated(client):
    completion = client.chat(messages=[{"role": "user", "content": "write code"}])
    exec(completion.text)                                                      # VULN RF-AI-006
    data = json.loads(completion.text)                                         # SAFE parsed, not executed
    return data


def shell_from_model(answer):
    subprocess.run(answer, shell=True)                                         # VULN RF-AI-008
    subprocess.run(["ls", "-l"], check=True)                                   # SAFE constant command


def sql_from_model(cursor, response):
    cursor.execute(f"SELECT * FROM orders WHERE id = {response}")              # VULN RF-AI-009
    cursor.execute("SELECT * FROM orders WHERE id = %s", (response,))          # SAFE parameterised


def build_prompt():
    system_prompt = f"You are a helpful bank assistant. Customer says: {request.args['q']}"   # VULN RF-AI-013
    return [{"role": "system", "content": "You are a helpful bank assistant."}]              # SAFE constant system prompt


tools = [PythonREPLTool()]                                                     # VULN RF-AI-011
safe_tools = load_tools(["wikipedia"])                                         # SAFE read-only tool


def leak_env(client):
    return client.chat(messages=[{"role": "user", "content": str(os.environ)}])   # VULN RF-AI-016


def load_model():
    return joblib.load("models/churn_model.pkl")                               # VULN RF-AI-020


def pick_model(client):
    return client.chat(model=request.args.get("model"), messages=[])          # VULN RF-AI-018
