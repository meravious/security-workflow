"""Get the main branch (the default branch of the repository) with its full history. No other branch, tag or pull request."""
import base64, json, os, shutil
from common import E, OUT, RAW, REPO, TMP, Blobs, git, history, run, text


def fetch():
    shutil.rmtree(TMP, ignore_errors=True)
    for d in (RAW, OUT):
        os.makedirs(d)
    branch = E("BRANCH")
    if not branch:
        raise SystemExit("::error::The name of the default branch is missing")
    run("git", "init", "--quiet", "--bare", REPO)
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    if E("TOKEN"):
        login = base64.b64encode(f"x-access-token:{E('TOKEN')}".encode()).decode()
        env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.extraheader", GIT_CONFIG_VALUE_0=f"AUTHORIZATION: basic {login}")
    run("git", "-C", REPO, "fetch", "--quiet", "--no-auto-gc", "--no-tags", E("REPO_URL"), f"+refs/heads/{branch}:refs/heads/{branch}", env=env)
    git("update-ref", "refs/baseline/head", f"refs/heads/{branch}")
    scope = {"branch": branch, "commits": int(git("rev-list", "--count", "refs/baseline/head")), "commit": text(git("rev-parse", "refs/baseline/head")).strip()}
    marks, blobs = history(lambda p: p.rsplit("/", 1)[-1] in (".gitattributes", ".gitmodules")), Blobs()
    lfs = any(p.endswith(".gitattributes") and b"filter=lfs" in blobs.read(blob) for p, blob in marks)
    submodules = any(p.endswith(".gitmodules") for p, _ in marks)
    scope["not_fetched"] = " and ".join(["Git LFS files"] * lfs + ["submodules"] * submodules)
    with open(f"{TMP}/scope.json", "w") as fh:
        json.dump(scope, fh)
    print(f"History of {branch}: {scope['commits']} commits up to {scope['commit'][:7]}")
