// Integration tests for `toit-cert-client` in both Direct (single-container)
// and Service Daemon (multi-container IPC) modes against a running `cert-provider`.

import cert-client show CertClient CertManager CertServiceDaemon MemoryCertStore
import cert-service show CertificateInfo CertificateServiceClient
import expect show *
import http
import net
import net.x509

main args/List:
  server-url := args.size >= 1 ? args[0] : "http://127.0.0.1:18080"
  admin-token := args.size >= 2 ? args[1] : "test-admin"

  test-direct-mode server-url admin-token
  test-ephemeral-mode server-url admin-token
  test-service-daemon-mode server-url admin-token
  print "cert_client_test passed!"

test-direct-mode server-url/string admin-token/string:
  network := net.open
  client := CertClient --server-url=server-url --network=network --install-common-roots=false
  store := MemoryCertStore
  manager := CertManager --client=client --store=store

  try:
    b1 := manager.ensure-certificate --current-ip="192.168.1.50" --wildcard=false --admin-token=admin-token
    expect (b1.hostname.ends-with ".iot.hexe.monster")
    expect-equals "192.168.1.50" b1.ip
    expect-equals false b1.wildcard
    expect-equals 1 store.full-bundle-write-count
    expect-equals 0 store.meta-write-count

    // IP change only updates metadata, NOT full cert/key blobs
    b2 := manager.ensure-certificate --current-ip="192.168.1.77" --wildcard=false
    expect-equals b1.cert-pem b2.cert-pem
    expect-equals "192.168.1.77" b2.ip
    expect-equals 1 store.full-bundle-write-count
    expect-equals 1 store.meta-write-count

    // Upgrade to wildcard cert
    b3 := manager.ensure-certificate --current-ip="192.168.1.77" --wildcard=true
    expect-equals true b3.wildcard
    expect-equals 2 store.full-bundle-write-count

    // Delete account via DELETE /v1/account and verify token is invalidated
    tok := store.get-token as string
    client.delete-account --token=tok
    err := catch: client.fetch-certificate --token=tok
    expect-not-null err
  finally:
    client.close
    network.close

test-ephemeral-mode server-url/string admin-token/string:
  store := MemoryCertStore
  manager := CertManager.ephemeral --server-url=server-url --store=store --install-common-roots=false

  b1 := manager.ensure-certificate --current-ip="10.0.1.10" --wildcard=false --admin-token=admin-token
  expect-equals "10.0.1.10" b1.ip
  b2 := manager.ensure-certificate --current-ip="10.0.1.11" --wildcard=false
  expect-equals b1.cert-pem b2.cert-pem
  expect-equals "10.0.1.11" b2.ip
  expect-equals 1 store.full-bundle-write-count
  expect-equals 1 store.meta-write-count

test-service-daemon-mode server-url/string admin-token/string:
  store := MemoryCertStore
  daemon := CertServiceDaemon
      --store=store
      --local-ip-override="172.16.4.10"
      --install-common-roots=false
  task:: daemon.run-daemon --check-interval=(Duration --s=60)
  sleep --ms=50

  ipc := (CertificateServiceClient).open
  sub := ipc.watch
  network := net.open

  try:
    // Daemon starts unprovisioned -> configure wakes it and fetches cert
    expect-null (ipc.get-certificate --wait=false)
    ipc.configure {
      "server_url": server-url,
      "admin_token": admin-token,
      "wildcard": false,
    }
    first := ipc.get-certificate --wait=true
    expect-not-null first
    expect-equals "172.16.4.10" first.ip

    // One-time admin_token must have been scrubbed after registration
    expect (not (store.get-config.contains "admin_token"))
    expect-not-null store.get-token

    notified1 := sub.receive
    expect-equals first.cert-pem notified1.cert-pem

    // Verify TLS handshake with certificate retrieved over IPC
    verify-tls-handshake network first

    // Force renewal triggers a new cert and notifies watch subscriber
    renewed := ipc.force-renew
    expect (renewed.cert-pem != first.cert-pem)
    notified2 := sub.receive
    expect-equals renewed.cert-pem notified2.cert-pem

    verify-tls-handshake network renewed
  finally:
    network.close
    sub.close
    ipc.close
    daemon.stop --wait

verify-tls-handshake network/net.Client info/CertificateInfo:
  tls-cert := info.to-tls-certificate
  root-cert := x509.Certificate.parse info.cert-pem
  tcp-socket := network.tcp-listen 0
  port := tcp-socket.local-address.port
  server := http.Server.tls --max-tasks=2 --certificate=tls-cert
  task::
    server.listen tcp-socket:: | req/http.RequestIncoming writer/http.ResponseWriter |
      writer.out.write "ipc-tls-ok"
      writer.close

  tls-client := http.Client.tls network
      --root-certificates=[root-cert]
      --server-name=info.hostname
  try:
    resp := tls-client.get --host="127.0.0.1" --port=port --path="/"
    expect-equals 200 resp.status-code
    expect-equals "ipc-tls-ok" resp.body.read-all.to-string
  finally:
    tls-client.close
    server.close
    tcp-socket.close
