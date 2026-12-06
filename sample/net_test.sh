#!/usr/bin/env bash
set -u
HOST="${1:-test.local}"
IP="${2:-127.0.0.1}"

echo "http  GET /"
curl -s -o /dev/null -w "      status %{http_code}, %{size_download} bytes\n" "http://${HOST}/" || echo "      no answer"

echo "http  POST /status"
curl -s -o /dev/null -w "      status %{http_code}\n" --data "host=lab01&state=ok" "http://${HOST}/status" || echo "      no answer"

echo "https GET / (self signed, -k)"
curl -sk -o /dev/null -w "      status %{http_code}\n" "https://${HOST}/" || echo "      no answer"

echo "dns   A ${HOST}"
if command -v dig >/dev/null; then
  dig +short "@${IP}" "${HOST}" A | sed 's/^/      /'
else
  echo "      dig not installed"
fi
