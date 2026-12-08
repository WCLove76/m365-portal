#!/usr/bin/env sh
# Creates the app certificate in ./certs. Upload certs/portal.crt to the app registration.
set -e
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 730 \
  -subj "/CN=M365 Portal" \
  -keyout certs/portal.key -out certs/portal.crt
chmod 600 certs/portal.key
echo "Created certs/portal.crt (upload this to Entra) and certs/portal.key (keep private)."
