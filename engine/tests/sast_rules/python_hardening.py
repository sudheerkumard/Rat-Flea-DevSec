# Fixture for engine/ratflea_engine/rules/sast/python_hardening.yaml (opengrep --test).
import random, ssl, tarfile
from flask_cors import CORS

def unpack(path):
    t = tarfile.open(path)
    # ruleid: ratflea.python.archive-extraction
    t.extractall("/srv/data")
    # ok: ratflea.python.archive-extraction
    t.extractall("/srv/data", filter="data")

# ruleid: ratflea.python.cors-any-origin-with-credentials
CORS(app, origins="*", supports_credentials=True)
# ok: ratflea.python.cors-any-origin-with-credentials
CORS(app, origins=["https://app.example.com"], supports_credentials=True)
# ruleid: ratflea.python.insecure-session-cookie
SESSION_COOKIE_SECURE = False
# ruleid: ratflea.python.debug-enabled
DEBUG = True
# ruleid: ratflea.python.csrf-exempt
WTF_CSRF_ENABLED = False

def make_reset_token():
    # ruleid: ratflea.python.weak-random-token
    return "".join(random.choice("abcdef0123456789") for _ in range(32))

def shuffle_cards(cards):
    # ok: ratflea.python.weak-random-token
    return random.sample(cards, len(cards))

# ruleid: ratflea.python.insecure-tls-version
ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
# ruleid: ratflea.python.bind-all-interfaces
sock.bind(("0.0.0.0", 8080))


@mcp.tool()
def disk_usage(path: str) -> str:
    # ruleid: ratflea.python.mcp-tool-shell-command
    return subprocess.run(f"du -sh {path}", shell=True, capture_output=True, text=True).stdout


@mcp.tool()
async def grep_logs(pattern: str) -> str:
    # ruleid: ratflea.python.mcp-tool-shell-command
    os.system("grep " + pattern + " /var/log/app.log")
    # ok: ratflea.python.mcp-tool-shell-command
    return subprocess.run(["grep", "--", pattern, "/var/log/app.log"], capture_output=True, text=True).stdout


def not_a_tool(path):
    # ok: ratflea.python.mcp-tool-shell-command
    return subprocess.run(f"du -sh {path}", shell=True).returncode
