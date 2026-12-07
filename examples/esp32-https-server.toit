// Copyright (C) 2026 Contributors.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.
//
// Example: ESP32 HTTPS status server using `toit-cert-client` and `toit-https-server`
// with zero `pkg-http` client TLS / `toit-cert-roots` flash overhead.
//
// In production, provision the device token once and store it in `BucketCertStore`
// rather than embedding an admin token in device firmware.

import cert-client show BucketCertStore CertClient CertManager
import http
import https-server
import net

SERVER-URL ::= "https://iot-cert.hexe.monster"
DEVICE-TOKEN ::= "replace-with-device-token"

main:
  network := net.open
  local-ip := network.address.stringify

  store := BucketCertStore
  if not store.get-token:
    store.set-token DEVICE-TOKEN

  client := CertClient --server-url=SERVER-URL --network=network
  manager := CertManager --client=client --store=store

  bundle := manager.ensure-certificate --current-ip=local-ip --wildcard=false
  print "Serving HTTPS for https://$bundle.hostname ($local-ip)"

  chain := bundle.to-tls13-certificate
  tcp-socket := network.tcp-listen 443
  server := https-server.Server --certificate=chain --max-tasks=4
  server.listen tcp-socket:: | request/http.RequestIncoming writer/http.ResponseWriter |
    writer.headers.set "Content-Type" "text/plain"
    writer.out.write "Hello from $bundle.hostname\n"
    writer.close
