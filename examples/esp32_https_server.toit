// Example: ESP32 HTTPS status server using `toit-cert-client`.
//
// In production, provision the device token once and store it in `BucketCertStore`
// rather than embedding an admin token in device firmware.

import cert-client show BucketCertStore CertClient CertManager
import http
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

  tls-cert := bundle.to-tls-certificate
  tcp-socket := network.tcp-listen 443
  server := http.Server.tls --max-tasks=4 --certificate=tls-cert
  server.listen tcp-socket:: | request/http.RequestIncoming writer/http.ResponseWriter |
    writer.headers.set "Content-Type" "text/plain"
    writer.out.write "Hello from $bundle.hostname\n"
    writer.close
