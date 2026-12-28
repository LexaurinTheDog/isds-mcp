"""CI: prove that secrets written by the Rust helper are read by the Python server and vice versa."""
import secrets as random
import subprocess
import sys

from isds_mcp import secrets

BIN = sys.argv[1]
prefix = "ci_interop:" + random.token_hex(16)
key, username = prefix + ":secret", prefix + ":username"
val = "Žluťoučký-kůň-42"
store = secrets.store()
try:
    subprocess.run([BIN, "write", key], input=val.encode(), check=True)
    if store.get(key) != val:
        raise RuntimeError("Python interop check failed")
    store.set(username, "uzivatel")
    subprocess.run([BIN, "check", username], input=b"uzivatel", check=True)
finally:
    store.delete(key)
    store.delete(username)
print("interop OK:", secrets.describe())
