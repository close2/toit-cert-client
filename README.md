# toit-cert-client

Toit client library and optional background service container for retrieving browser-trusted HTTPS certificates and updating local IP DNS records via [cert-provider-for-toit](https://github.com/close2/cert-provider-for-toit).

## Features
- **Dual-mode:** Run directly inside your app container (`CertManager` / `CertManager.ephemeral`) **or** as a standalone background Toit container (`CertServiceDaemon`) sharing certificates over [toit-cert-service](https://github.com/close2/toit-cert-service).
- **Flash-friendly NVS storage (`BucketCertStore`):** Stores `cfg`, `token`, `meta`, `cert`, and `key` separately so DHCP IP updates only rewrite ~80 bytes in `meta`.
- **Ephemeral networking:** `CertManager.ephemeral` and `CertServiceDaemon` only open WiFi/TCP sockets during actual IP checks or renewals.
- **Renewal notifications:** Consumer containers subscribe via `CertificateServiceClient.watch` to hot-reload `http.Server.tls`.
- **Single or wildcard certs:** Supports `--wildcard=false` (default) and `--wildcard=true`.

## Mode 1: Direct In-Process Usage (Single Container)
```toit
import cert-client show BucketCertStore CertClient CertManager

store := BucketCertStore
client := CertClient --server-url="https://iot-cert.hexe.monster"
manager := CertManager --client=client --store=store
bundle := manager.ensure-certificate --current-ip=local-ip
tls-cert := bundle.to-tls-certificate
```

## Mode 2: Separate Service Container (ESP32 Jaguar)
Install [containers/cert-daemon.toit](containers/cert-daemon.toit) as a dedicated container and provision it once:
```bash
jag container install cert-daemon containers/cert-daemon.toit
jag run tools/provision.toit -- --server-url=https://iot-cert.hexe.monster --token=<DEVICE_TOKEN>
```
Then any application container only needs [toit-cert-service](https://github.com/close2/toit-cert-service):
```toit
import cert-service show CertificateServiceClient

cert-client := (CertificateServiceClient).open --timeout=(Duration --s=30)
info := cert-client.get-certificate --wait=true
tls-cert := info.to-tls-certificate
```
