#!/usr/bin/env bash
# End-to-end: Go server + Rust client(sender) + Rust receiver, over TLS.
# 用法： ./scripts/rust-e2e.sh   （需要有 go 和 cargo）
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/natproxy-rust-e2e.XXXXXX")"
CTRL_PORT=17000
ADMIN_PORT=19100
HTTP_PORT=19180
UI_PORT=19686

cleanup() { kill ${SPID:-} ${CPID:-} ${RPID:-} ${HPID:-} 2>/dev/null || true; }
trap cleanup EXIT

if ! command -v cargo >/dev/null && [ -f "$HOME/.cargo/env" ]; then . "$HOME/.cargo/env"; fi

cd "$ROOT"
go build -o "$TMP/natproxy-go" ./cmd/natproxy
(cd rust && cargo build --release >/dev/null)
RS="$ROOT/rust/target/release/natproxy-rs"

mkdir -p "$TMP/www"
echo "hello from intranet web" > "$TMP/www/index.html"
python3 -m http.server "$HTTP_PORT" --bind 127.0.0.1 --directory "$TMP/www" > "$TMP/http.log" 2>&1 &
HPID=$!

"$TMP/natproxy-go" server --listen "127.0.0.1:$CTRL_PORT" --admin-listen "127.0.0.1:$ADMIN_PORT" \
  --data-dir "$TMP/data" > "$TMP/server.log" 2>&1 &
SPID=$!
for _ in $(seq 1 50); do curl -sf "http://127.0.0.1:$ADMIN_PORT/api/health" >/dev/null && break; sleep 0.1; done

ADMIN_TOKEN="$(cat "$TMP/data/admin-token")"
RECV_TOKEN="$(cat "$TMP/data/receiver-token")"
CA="$TMP/data/tls-selfsigned.crt"

KEY="$(curl -s -X POST -H "X-Admin-Token: $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d "{\"name\":\"web\",\"services\":[{\"name\":\"web\",\"protocol\":\"http\",\"target_host\":\"127.0.0.1\",\"target_port\":$HTTP_PORT}]}" \
  "http://127.0.0.1:$ADMIN_PORT/api/keys" | python3 -c 'import json,sys; print(json.load(sys.stdin)["key"]["token"])')"

"$RS" client --server "127.0.0.1:$CTRL_PORT" --key "$KEY" --tls-ca "$CA" > "$TMP/client.log" 2>&1 &
CPID=$!
for _ in $(seq 1 50); do
  ON="$(curl -s -H "X-Admin-Token: $ADMIN_TOKEN" "http://127.0.0.1:$ADMIN_PORT/api/keys" | python3 -c 'import json,sys; print(json.load(sys.stdin)["keys"][0]["online"])')"
  [ "$ON" = "True" ] && break
  sleep 0.1
done
[ "$ON" = "True" ] || { echo "rust client did not come online"; cat "$TMP/client.log"; exit 1; }

"$RS" receiver --server "127.0.0.1:$CTRL_PORT" --token "$RECV_TOKEN" --tls-ca "$CA" \
  --ui "127.0.0.1:$UI_PORT" > "$TMP/receiver.log" 2>&1 &
RPID=$!
for _ in $(seq 1 50); do curl -sf "http://127.0.0.1:$UI_PORT/api/state" >/dev/null && break; sleep 0.1; done

LOCAL="$(curl -s -X POST -H 'Content-Type: application/json' -d '{"service":"web"}' \
  "http://127.0.0.1:$UI_PORT/api/mappings" | python3 -c 'import json,sys; print(json.load(sys.stdin)["mapping"]["local_addr"])')"

BODY="$(curl -s "http://$LOCAL/index.html")"
echo "response: $BODY"
[ "$BODY" = "hello from intranet web" ] && echo "RUST E2E OK"
