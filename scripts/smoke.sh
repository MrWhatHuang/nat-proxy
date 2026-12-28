#!/usr/bin/env bash
# 本地一键冒烟：server + client + receiver + 一个内网 HTTP 服务，验证 HTTP 隧道。
# 用法： ./scripts/smoke.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/natproxy-smoke.XXXXXX")"
BIN="$TMP/natproxy"
CTRL_PORT=17000
ADMIN_PORT=19100
HTTP_PORT=19180
UI_PORT=19686

cleanup() { kill ${SPID:-} ${CPID:-} ${RPID:-} ${HPID:-} 2>/dev/null || true; }
trap cleanup EXIT

cd "$ROOT"
go build -o "$BIN" ./cmd/natproxy
mkdir -p "$TMP/www"
echo "hello from intranet web" > "$TMP/www/index.html"

python3 -m http.server "$HTTP_PORT" --bind 127.0.0.1 --directory "$TMP/www" > "$TMP/http.log" 2>&1 &
HPID=$!
"$BIN" server --listen 127.0.0.1:$CTRL_PORT --admin-listen 127.0.0.1:$ADMIN_PORT --data-dir "$TMP/data" > "$TMP/server.log" 2>&1 &
SPID=$!

for _ in $(seq 1 50); do curl -sf "http://127.0.0.1:$ADMIN_PORT/api/health" >/dev/null && break; sleep 0.1; done
TOKEN="$(cat "$TMP/data/admin-token")"

KEY="$(curl -s -X POST -H "X-Admin-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"name\":\"web\",\"protocol\":\"http\",\"target_host\":\"127.0.0.1\",\"target_port\":$HTTP_PORT}" \
  "http://127.0.0.1:$ADMIN_PORT/api/keys" | python3 -c 'import json,sys; print(json.load(sys.stdin)["key"]["token"])')"

"$BIN" client --server "127.0.0.1:$CTRL_PORT" --key "$KEY" > "$TMP/client.log" 2>&1 &
CPID=$!

for _ in $(seq 1 50); do
  ON="$(curl -s -H "X-Admin-Token: $TOKEN" "http://127.0.0.1:$ADMIN_PORT/api/keys" | python3 -c 'import json,sys; print(json.load(sys.stdin)["keys"][0]["online"])')"
  [ "$ON" = "True" ] && break
  sleep 0.1
done

"$BIN" receiver --server "127.0.0.1:$CTRL_PORT" --token "$TOKEN" --ui "127.0.0.1:$UI_PORT" > "$TMP/receiver.log" 2>&1 &
RPID=$!
for _ in $(seq 1 50); do curl -sf "http://127.0.0.1:$UI_PORT/api/state" >/dev/null && break; sleep 0.1; done
sleep 0.3

LOCAL="$(curl -s -X POST -H 'Content-Type: application/json' -d '{"service":"web"}' \
  "http://127.0.0.1:$UI_PORT/api/mappings" | python3 -c 'import json,sys; print(json.load(sys.stdin)["mapping"]["local_addr"])')"

echo "tunnel local address: http://$LOCAL/"
BODY="$(curl -s "http://$LOCAL/")"
echo "response: $BODY"
[ "$BODY" = "hello from intranet web" ] && echo "SMOKE OK"
