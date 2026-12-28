"""CI: prove that secrets written by the Rust helper are read by the Python server and vice versa."""
import subprocess
import sys

from isds_mcp import secrets

BIN = sys.argv[1]
key, val = "ci_interop:secret", "Žluťoučký-kůň-42"

subprocess.run([BIN, "write", key, val], check=True)
got = secrets.store().get(key)
assert got == val, f"python read {got!r}"

secrets.store().set("ci_interop:username", "uzivatel")
out = subprocess.run([BIN, "read", "ci_interop:username"], check=True, capture_output=True, text=True).stdout.strip()
assert out == "uzivatel", f"rust read {out!r}"

secrets.store().delete(key)
secrets.store().delete("ci_interop:username")
print("interop OK:", secrets.describe())
