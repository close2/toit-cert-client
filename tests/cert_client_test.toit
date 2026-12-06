// Integration test for `toit-cert-client` against a running `cert-provider` instance.

import cert-client show CertClient CertManager MemoryCertStore
import expect show *
import http
import net
import net.x509

main args/List:
  server-url := args.size >= 1 ? args[0] : "http://127.0.0.1:18080"
  admin-token := args.size >= 2 ? args[1] : "test-admin"

  network := net.open
  client := CertClient --server-url=server-url --network=network --install-common-roots=false
  store := MemoryCertStore
  manager := CertManager --client=client --store=store

  try:
    // 1. Register + fetch single-name cert
    b1 := manager.ensure-certificate --current-ip="192.168.1.50" --wildcard=false --admin-token=admin-token
    expect (b1.hostname.ends-with ".iot.hexe.monster")
    expect-equals "192.168.1.50" b1.ip
    expect-equals false b1.wildcard
    expect (b1.cert-pem.contains "BEGIN CERTIFICATE")
    expect (b1.key-pem.contains "BEGIN PRIVATE KEY")

    // 2. IP change reuses cached cert (only updates DNS via PUT /v1/ip)
    b2 := manager.ensure-certificate --current-ip="192.168.1.77" --wildcard=false
    expect-equals b1.cert-pem b2.cert-pem
    expect-equals b1.key-pem b2.key-pem
    expect-equals "192.168.1.77" b2.ip

    // 3. Upgrade to wildcard cert
    b3 := manager.ensure-certificate --current-ip="192.168.1.77" --wildcard=true
    expect-equals true b3.wildcard

    // 4. Subsequent single-cert call still satisfies via cached wildcard cert
    b4 := manager.ensure-certificate --current-ip="192.168.1.77" --wildcard=false
    expect-equals b3.cert-pem b4.cert-pem

    // 5. Real TLS handshake using http.Server.tls + http.Client.tls
    tls-cert := b3.to-tls-certificate
    root-cert := x509.Certificate.parse b3.cert-pem
    tcp-socket := network.tcp-listen 0
    port := tcp-socket.local-address.port
    server := http.Server.tls --max-tasks=2 --certificate=tls-cert
    task::
      server.listen tcp-socket:: | req/http.RequestIncoming writer/http.ResponseWriter |
        writer.headers.set "Content-Type" "text/plain"
        writer.out.write "hello-tls"
        writer.close

    tls-client := http.Client.tls network
        --root-certificates=[root-cert]
        --server-name=b3.hostname
    try:
      resp := tls-client.get --host="127.0.0.1" --port=port --path="/"
      expect-equals 200 resp.status-code
      expect-equals "hello-tls" resp.body.read-all.to-string
    finally:
      tls-client.close
      server.close
      tcp-socket.close

    print "cert_client_test passed! hostname=$b3.hostname"
  finally:
    client.close
    network.close
