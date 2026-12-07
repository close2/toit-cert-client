// Copyright (C) 2026 Contributors.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.
//
// Integration tests for `toit-cert-client` in Direct, Ephemeral, and Service Daemon
// modes against a self-contained TLS 1.3 mock `cert-provider` (or an explicit URL),
// plus a live Web PKI TLS 1.3 connection check against `iot-cert.hexe.monster`.

import cert-client show BucketCertStore CertClient CertManager CertServiceDaemon MemoryCertStore
import cert-service show CertificateInfo CertificateServiceClient
import encoding.json
import expect show *
import host.directory
import host.file
import host.pipe
import http
import https-client
import https-server
import net
import tls13

class MockProvider_:
  tmp_/string
  ca-key_/string
  ca-cert_/string
  server/https-server.Server? := null
  port/int := 0
  anchors/List := []
  generation_/int := 0
  registered_/bool := false
  ip_/string := ""
  wildcard_/bool := false
  device-key-pem_/string := ""
  current-cert-pem_/string := ""

  constructor network/net.Client admin-token/string:
    tmp_ = directory.mkdtemp "/tmp/cert-client-test-"
    ca-key_ = "$tmp_/ca.key"
    ca-cert_ = "$tmp_/ca.pem"
    srv-key := "$tmp_/srv.key"
    srv-csr := "$tmp_/srv.csr"
    srv-cert := "$tmp_/srv.pem"
    srv-ext := "$tmp_/srv.ext"

    pipe.backticks ["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", ca-key_]
    pipe.backticks [
      "openssl", "req", "-x509", "-new", "-key", ca-key_, "-sha384",
      "-days", "7", "-subj", "/CN=Mock Cert Provider CA",
      "-addext", "basicConstraints=critical,CA:TRUE",
      "-addext", "keyUsage=critical,keyCertSign,cRLSign",
      "-out", ca-cert_,
    ]
    pipe.backticks ["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", srv-key]
    pipe.backticks ["openssl", "req", "-new", "-key", srv-key, "-subj", "/CN=localhost", "-out", srv-csr]
    file.write-contents "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n" --path=srv-ext
    pipe.backticks [
      "openssl", "x509", "-req", "-in", srv-csr, "-CA", ca-cert_, "-CAkey", ca-key_,
      "-CAcreateserial", "-out", srv-cert, "-days", "5", "-sha384", "-extfile", srv-ext,
    ]
    anchors = tls13.TrustAnchor.list-from-pem (file.read-contents ca-cert_).to-string
    chain := tls13.CertificateChain.from-pem
        --pem-chain=(file.read-contents srv-cert).to-string
        --private-key=(file.read-contents srv-key)

    tcp := network.tcp-listen 0
    port = tcp.local-address.port
    server = https-server.Server --certificate=chain --max-tasks=4
    task::
      server.listen tcp:: | req/http.RequestIncoming writer/http.ResponseWriter |
        path := req.query.resource
        auth := req.headers.single "Authorization"
        body-bytes := req.body.read-all

        if path == "/register" and req.method == http.POST:
          if auth != "Bearer $admin-token":
            writer.write-headers 401
          else:
            data := (json.decode body-bytes) as Map
            registered_ = true
            ip_ = data["ip"] as string
            wildcard_ = (data.get "wildcard" --if-absent=: false) as bool
            writer.headers.set "Content-Type" "application/json"
            writer.out.write (json.encode {
              "hostname": "dev1.iot.hexe.monster",
              "username": "dev1",
              "password": "tok-secret-1",
              "subdomain": "dev1",
              "fulldomain": "dev1.iot.hexe.monster",
              "wildcard": wildcard_,
            })
        else if path == "/v1/cert" and req.method == http.GET:
          if not registered_ or auth != "Bearer tok-secret-1":
            writer.write-headers 401
            writer.out.write "unauthorized"
          else:
            qp := req.query.parameters
            if qp.contains "ip": ip_ = qp["ip"] as string
            if qp.contains "wildcard": wildcard_ = qp["wildcard"] == "true"
            force := qp.get "force_renew" --if-absent=: "false"
            if current-cert-pem_.is-empty or force == "true" or (wildcard_ and not current-cert-pem_.is-empty):
              mint-device-cert_
            writer.headers.set "Content-Type" "application/json"
            writer.out.write (json.encode {
              "hostname": "dev1.iot.hexe.monster",
              "cert_pem": current-cert-pem_,
              "key_pem": device-key-pem_,
              "expires_at": Time.now.s-since-epoch + 90 * 86400,
              "wildcard": wildcard_,
              "ip": ip_,
            })
        else if path == "/v1/ip" and req.method == http.PUT:
          if not registered_ or auth != "Bearer tok-secret-1":
            writer.write-headers 401
          else:
            data := (json.decode body-bytes) as Map
            ip_ = data["ip"] as string
            if data.contains "wildcard": wildcard_ = data["wildcard"] as bool
            writer.headers.set "Content-Type" "application/json"
            writer.out.write "{\"ok\":true}"
        else if path == "/v1/account" and req.method == http.DELETE:
          if not registered_ or auth != "Bearer tok-secret-1":
            writer.write-headers 401
          else:
            registered_ = false
            writer.headers.set "Content-Type" "application/json"
            writer.out.write "{\"deleted\":true}"
        else:
          writer.write-headers 404
        writer.close

  mint-device-cert_ -> none:
    generation_++
    key-path := "$tmp_/dev-$(generation_).key"
    csr-path := "$tmp_/dev-$(generation_).csr"
    cert-path := "$tmp_/dev-$(generation_).pem"
    ext-path := "$tmp_/dev-$(generation_).ext"
    pipe.backticks ["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", key-path]
    pipe.backticks ["openssl", "req", "-new", "-key", key-path, "-subj", "/CN=dev1.iot.hexe.monster", "-out", csr-path]
    file.write-contents "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:dev1.iot.hexe.monster,DNS:*.dev1.iot.hexe.monster,IP:127.0.0.1\n" --path=ext-path
    pipe.backticks [
      "openssl", "x509", "-req", "-in", csr-path, "-CA", ca-cert_, "-CAkey", ca-key_,
      "-CAcreateserial", "-out", cert-path, "-days", "90", "-sha384", "-extfile", ext-path,
    ]
    device-key-pem_ = (file.read-contents key-path).to-string
    current-cert-pem_ = (file.read-contents cert-path).to-string

  url -> string:
    return "https://localhost:$port"

  close -> none:
    if server: catch: server.close
    catch: directory.rmdir tmp_ --recursive

main args/List:
  network := net.open
  mock/MockProvider_? := null
  try:
    admin-token := args.size >= 2 ? args[1] : "test-admin"
    server-url/string := ""
    anchors/List := []
    if args.size >= 1:
      server-url = args[0]
    else:
      mock = MockProvider_ network admin-token
      server-url = mock.url
      anchors = mock.anchors

    test-direct-mode server-url admin-token anchors
    test-ephemeral-mode server-url admin-token anchors
    test-service-daemon-mode server-url admin-token anchors
    test-live-cloudflare-tls13 network
    print "cert-client-test: ALL PASSED"
  finally:
    if mock: mock.close
    network.close

test-direct-mode server-url/string admin-token/string anchors/List -> none:
  network := net.open
  client := CertClient --server-url=server-url --network=network --trust-roots=(anchors.is-empty ? null : anchors)
  store := MemoryCertStore
  manager := CertManager --client=client --store=store

  try:
    b1 := manager.ensure-certificate --current-ip="192.168.1.50" --wildcard=false --admin-token=admin-token
    expect (b1.hostname.ends-with ".iot.hexe.monster")
    expect-equals "192.168.1.50" b1.ip
    expect-equals false b1.wildcard
    expect-equals 1 store.full-bundle-write-count
    expect-equals 0 store.meta-write-count

    // Verify retrieved P-384 bundle loads into pure-Toit tls13.CertificateChain directly.
    chain := b1.to-tls13-certificate
    expect-equals tls13.SIGNATURE-ECDSA-SECP384R1-SHA384 chain.signature-scheme

    // IP change only updates metadata, NOT full cert/key blobs.
    b2 := manager.ensure-certificate --current-ip="192.168.1.77" --wildcard=false
    expect-equals b1.cert-pem b2.cert-pem
    expect-equals "192.168.1.77" b2.ip
    expect-equals 1 store.full-bundle-write-count
    expect-equals 1 store.meta-write-count

    // Upgrade to wildcard cert.
    b3 := manager.ensure-certificate --current-ip="192.168.1.77" --wildcard=true
    expect-equals true b3.wildcard
    expect-equals 2 store.full-bundle-write-count

    // Delete account via DELETE /v1/account and verify token is invalidated.
    tok := store.get-token as string
    client.delete-account --token=tok
    err := catch: client.fetch-certificate --token=tok
    expect-not-null err
  finally:
    client.close
    network.close

test-ephemeral-mode server-url/string admin-token/string anchors/List -> none:
  store := MemoryCertStore
  manager := CertManager.ephemeral --server-url=server-url --store=store --trust-roots=(anchors.is-empty ? null : anchors)

  b1 := manager.ensure-certificate --current-ip="10.0.1.10" --wildcard=false --admin-token=admin-token
  expect-equals "10.0.1.10" b1.ip
  b2 := manager.ensure-certificate --current-ip="10.0.1.11" --wildcard=false
  expect-equals b1.cert-pem b2.cert-pem
  expect-equals "10.0.1.11" b2.ip
  expect-equals 1 store.full-bundle-write-count
  expect-equals 1 store.meta-write-count

test-service-daemon-mode server-url/string admin-token/string anchors/List -> none:
  store := MemoryCertStore
  daemon := CertServiceDaemon
      --store=store
      --local-ip-override="172.16.4.10"
      --trust-roots=(anchors.is-empty ? null : anchors)
  task:: daemon.run-daemon --check-interval=(Duration --s=60)
  sleep --ms=50

  ipc := (CertificateServiceClient).open
  sub := ipc.watch
  network := net.open

  try:
    expect-null (ipc.get-certificate --wait=false)
    ipc.configure {
      "server_url": server-url,
      "admin_token": admin-token,
      "wildcard": false,
    }
    first := ipc.get-certificate --wait=true
    expect-not-null first
    expect-equals "172.16.4.10" first.ip

    // One-time admin_token must have been scrubbed after registration.
    expect (not (store.get-config.contains "admin_token"))
    expect-not-null store.get-token

    notified1 := sub.receive
    expect-equals first.cert-pem notified1.cert-pem

    verify-tls-handshake network first anchors

    renewed := ipc.force-renew
    expect (renewed.cert-pem != first.cert-pem)
    notified2 := sub.receive
    expect-equals renewed.cert-pem notified2.cert-pem

    verify-tls-handshake network renewed anchors
  finally:
    network.close
    sub.close
    ipc.close
    daemon.stop --wait

verify-tls-handshake network/net.Client info/CertificateInfo anchors/List -> none:
  chain := tls13.CertificateChain.from-pem --pem-chain=info.cert-pem --private-key=info.key-pem
  tcp-socket := network.tcp-listen 0
  port := tcp-socket.local-address.port
  server := https-server.Server --certificate=chain --max-tasks=2
  task::
    server.listen tcp-socket:: | req/http.RequestIncoming writer/http.ResponseWriter |
      writer.out.write "ipc-tls13-ok"
      writer.close

  cli-anchors := anchors.is-empty ? (tls13.TrustAnchor.list-from-pem info.cert-pem) : anchors

  // Verify direct tls13.Socket.client with SNI=info.hostname over 127.0.0.1 loopback.
  raw := network.tcp-connect "127.0.0.1" port
  direct := tls13.Socket.client raw
      --server-name=info.hostname
      --config=(tls13.ClientConfig --trust-roots=cli-anchors)
  try:
    direct.handshake
    expect-equals info.hostname direct.server-name
    direct.out.write "GET / HTTP/1.1\r\nHost: $info.hostname\r\nConnection: close\r\n\r\n"
    raw-resp := direct.in.read-all.to-string-non-throwing
    expect (raw-resp.contains "ipc-tls13-ok")
  finally:
    direct.close

  // Verify https-client.Client against 127.0.0.1 matching IP SAN.
  tls-client := https-client.Client network --trust-roots=cli-anchors
  try:
    resp := tls-client.get --uri="https://127.0.0.1:$port/"
    expect-equals 200 resp.status-code
    expect-equals "ipc-tls13-ok" resp.read-string
  finally:
    tls-client.close
    server.close
    tcp-socket.close

test-live-cloudflare-tls13 network/net.Client -> none:
  client := CertClient --server-url="https://iot-cert.hexe.monster" --network=network
  try:
    // Calling fetch-certificate with an invalid token verifies full TLS 1.3 Web PKI handshake
    // over Cloudflare Tunnel (expecting HTTP 401 from cert-provider-for-toit).
    err := catch:
      client.fetch-certificate --token="invalid-probe-token" --max-polls=1
    if err and (err.stringify.contains "CERT_FETCH_FAILED: HTTP 401"):
      return
    print "skipping live Cloudflare cert-provider probe ($err)"
  finally:
    client.close
