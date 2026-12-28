"""Verify the tag before creating a draft release or building the Python distribution."""
import os
import re
import subprocess
import tomllib
from pathlib import Path

root = Path(__file__).resolve().parents[2]
tag = os.environ["GITHUB_REF_NAME"]
if os.environ["GITHUB_REF_TYPE"] != "tag" or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
    raise SystemExit("Expected a version tag vX.Y.Z")

subprocess.run(["git", "merge-base", "--is-ancestor", "HEAD", "refs/remotes/origin/main"], cwd=root, check=True)
for file, table in [("pyproject.toml", "project"), ("setup-tool/Cargo.toml", "package")]:
    with (root / file).open("rb") as stream:
        if tomllib.load(stream)[table]["version"] != tag[1:]:
            raise SystemExit(f"{file} version does not match the release tag")
