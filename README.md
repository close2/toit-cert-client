# toit-cert-client

Toit client library and optional background service container for retrieving browser-trusted HTTPS certificates and updating local IP DNS records via [cert-provider-for-toit](https://github.com/close2/cert-provider-for-toit).

## Features
- **Dual-mode:** Run directly inside your app container (`CertManager` / `CertManager.ephemeral`) **or** as a standalone background Toit container (`CertServiceDaemon`) sharing certificates over [toit-cert-service](https://github.com/close2/toit-cert-service).
- **Flash-friendly NVS storage (`BucketCertStore`):** Stores `cfg`, `token`, `meta`, `cert`, and `key` separately so DHCP IP updates only rewrite ~80 bytes in `meta`.
- **Ephemeral networking:** `CertManager.ephemeral` and `CertServiceDaemon` only open WiFi/TCP sockets during actual IP checks or renewals.
- **Renewal notifications:** Consumer containers subscribe via `CertificateServiceClient.watch` to hot-reload `https-server.Server`.
- **Zero legacy MbedTLS client stack:** Built directly on pure-Toit [toit-https-client](https://github.com/close2/toit-https-client) + [toit-tls13](https://github.com/close2/toit-tls13) with no `pkg-http` client TLS, `lib/tls`, `net.x509`, or `toit-cert-roots` overhead.
- **Single or wildcard certs:** Supports `--wildcard=false` (default) and `--wildcard=true`.

## Mode 1: Direct In-Process Usage (Single Container)
```toit
import cert-client show BucketCertStore CertClient CertManager

store := BucketCertStore
client := CertClient --server-url="https://iot-cert.hexe.monster"
manager := CertManager --client=client --store=store
bundle := manager.ensure-certificate --current-ip=local-ip
chain := bundle.to-tls13-certificate
```

## Mode 2: Separate Service Container (ESP32 Jaguar)
Install [containers/cert-daemon.toit](containers/cert-daemon.toit) as a dedicated container and provision it once:
```bash
jag container install cert-daemon containers/cert-daemon.toit
jag run tools/provision.toit -- --server-url=https://iot-cert.hexe.monster --token=<DEVICE_TOKEN>
```
Then any application container only needs [toit-cert-service](https://github.com/close2/toit-cert-service) and [toit-tls13](https://github.com/close2/toit-tls13):
```toit
import cert-service show CertificateServiceClient
import tls13

cert-client := (CertificateServiceClient).open --timeout=(Duration --s=30)
info := cert-client.get-certificate --wait=true
chain := tls13.CertificateChain.from-pem --pem-chain=info.cert-pem --private-key=info.key-pem
```
