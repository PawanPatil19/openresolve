#!/usr/bin/env bash
# The body of the "OpenResolve resolve" GitHub Action (action.yml). Inputs arrive as OR_* variables.
# Needs only bash, curl and python3, which GitHub-hosted runners have. The token never goes on a
# command line or into the log: curl reads it from a config file, and it is masked.
set -euo pipefail

work=""
outputs_written=0

# Text for the log. Escapes %, CR and LF the way workflow commands expect, so server text or inputs
# cannot start a new line that GitHub would read as a workflow command.
esc() {
  local s=$1
  s=${s//'%'/%25}
  s=${s//$'\r'/%0D}
  s=${s//$'\n'/%0A}
  printf '%s' "$s"
}

# Writes the outputs. Values go through a random heredoc delimiter, so a value cannot add outputs.
write_outputs() {
  outputs_written=1
  python3 - "$1" "${work:+$work/resp.json}" <<'PY'
import json, os, secrets, sys
found = sys.argv[1] == "true"
out = {"found": "true" if found else "false", "ref": "", "external-id": "", "handle": "", "assurance": ""}
if found:
    data = json.load(open(sys.argv[2]))
    ref = data["ref"]
    out.update({"ref": ref, "external-id": ref.split(":", 2)[2], "handle": data.get("handle") or "",
                "assurance": data.get("assurance") or ""})
with open(os.environ["GITHUB_OUTPUT"], "a") as f:
    for name, value in out.items():
        delim = "EOF_" + secrets.token_hex(16)
        f.write(f"{name}<<{delim}\n{value}\n{delim}\n")
if found:
    line = f"found=true ref={out['ref']} assurance={out['assurance']}"
    print(line.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A"))
PY
}

# Fails the step. Outputs are still set (found=false, the rest empty), so later steps can read them.
fail() {
  if [ "$outputs_written" = 0 ]; then
    write_outputs false > /dev/null 2>&1 || true
  fi
  echo "::error title=OpenResolve::$(esc "$*")"
  exit 1
}

# Refuses a token with a line break: it could not be masked as one value or sent as one header.
check_token() {
  case "$2" in
    *$'\n'*|*$'\r'*) fail "the $1 contains a line break" ;;
  esac
}

# A curl config line `header = "Authorization: <scheme> <token>"`, quoted for curl's config syntax.
auth_config() {
  local t=$2
  t=${t//\\/\\\\}
  t=${t//\"/\\\"}
  printf 'header = "Authorization: %s %s"\n' "$1" "$t"
}

[ -n "${OR_URL:-}" ] || fail "the 'url' input is required"
[ -n "${OR_TO:-}" ] || fail "the 'to' input is required"
[ -n "${OR_PURPOSE:-}" ] || fail "the 'purpose' input is required"
[ -n "${OR_FROM:-}" ] || fail "the 'from' input is empty"
case "${OR_FAIL_ON_MISS:-false}" in
  true|false) ;;
  *) fail "'fail-on-miss' must be true or false" ;;
esac
base_url=${OR_URL%/}
# The OIDC audience defaults to the server's own URL, so a token made for one deployment does not work
# at another. The server's `oidc.audience` must be the same string.
audience=${OR_AUDIENCE:-$base_url}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

token="${OR_TOKEN:-}"
if [ -z "$token" ]; then
  if [ -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ] || [ -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ]; then
    fail "no 'token' input and no GitHub OIDC token. Add 'permissions: id-token: write' to the job, or pass a static token."
  fi
  check_token "GitHub token request token" "$ACTIONS_ID_TOKEN_REQUEST_TOKEN"
  echo "::add-mask::$ACTIONS_ID_TOKEN_REQUEST_TOKEN"
  aud=$(OR_AUD="$audience" python3 -c 'import os, urllib.parse; print(urllib.parse.quote(os.environ["OR_AUD"], safe=""))')
  auth_config bearer "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" > "$work/idreq.conf"
  code=$(curl -sS -K "$work/idreq.conf" -o "$work/idtoken.json" -w '%{http_code}' \
      --max-time 30 --retry 2 --retry-delay 2 \
      "${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=${aud}") || fail "could not reach GitHub to get an OIDC token"
  rm -f "$work/idreq.conf"
  [ "$code" = 200 ] || fail "GitHub refused the OIDC token request (HTTP $code)"
  token=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["value"])' "$work/idtoken.json") \
    || fail "GitHub returned an unexpected OIDC token response"
  rm -f "$work/idtoken.json"
fi
check_token token "$token"
echo "::add-mask::$token"

python3 - "$work/body.json" <<'PY'
import json, os, sys
body = {"from": os.environ["OR_FROM"], "to": os.environ["OR_TO"], "purpose": os.environ["OR_PURPOSE"]}
if os.environ.get("OR_MIN_ASSURANCE"):
    body["min_assurance"] = os.environ["OR_MIN_ASSURANCE"]
with open(sys.argv[1], "w") as f:
    json.dump(body, f)
PY

auth_config Bearer "$token" > "$work/curl.conf"
unset token
code=$(curl -sS -K "$work/curl.conf" -o "$work/resp.json" -D "$work/headers.txt" -w '%{http_code}' \
  -H 'Content-Type: application/json' -H 'Accept: application/json' \
  --data-binary @"$work/body.json" --max-time 30 "${base_url}/v1/resolve") \
  || fail "could not reach OpenResolve at ${base_url}"
rm -f "$work/curl.conf"

detail() {
  python3 - "$work/resp.json" 2>/dev/null <<'PY' || true
import json, sys
d = json.load(open(sys.argv[1])).get("detail", "")
if isinstance(d, list):  # FastAPI validation errors
    d = "; ".join(f"{'.'.join(map(str, e.get('loc', [])[1:]))}: {e.get('msg', '')}" for e in d)
print(d)
PY
}

case "$code" in
  200)
    write_outputs true || { outputs_written=0; fail "OpenResolve returned an unexpected response"; }
    ;;
  404)
    write_outputs false
    if [ "$OR_FAIL_ON_MISS" = true ]; then
      fail "no match for $OR_FROM in $OR_TO (or this client may not resolve it), and fail-on-miss is true"
    fi
    echo "$(esc "No match for $OR_FROM in $OR_TO.")"
    ;;
  401)
    fail "OpenResolve said unauthorized (401). Check the token, or that a client's oidc block matches this repository, ref and audience '$audience'."
    ;;
  403)
    fail "OpenResolve refused the request (403)."
    ;;
  422)
    fail "OpenResolve rejected the request (422): $(detail)"
    ;;
  429)
    retry=$(grep -i '^retry-after:' "$work/headers.txt" | tr -d '\r' | awk '{print $2}' || true)
    fail "OpenResolve rate limit hit (429). Retry after ${retry:-a while} seconds."
    ;;
  5??)
    fail "OpenResolve server error (HTTP $code)."
    ;;
  *)
    fail "unexpected answer from OpenResolve (HTTP $code)."
    ;;
esac
