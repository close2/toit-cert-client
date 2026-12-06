# toit-cert-client

Toit client library for retrieving browser-trusted HTTPS certificates and updating local IP DNS records via [cert-provider-for-toit](https://github.com/close2/cert-provider-for-toit).

## Features
- Persists device token and certificate bundle in flash (`BucketCertStore`).
- Updates Cloudflare LAN `A`/`AAAA` records immediately when DHCP IP changes (`PUT /v1/ip`) without re-issuing certificates.
- Renews automatically before expiry (`30 days` default) and handles async `202 Accepted` retries.
- Supports both single-hostname (`--wildcard=false`, default) and wildcard (`--wildcard=true`) certificates.
- Converts downloaded PEM chains directly to `tls.Certificate`.

## Usage
```toit
import cert-client show BucketCertStore CertClient CertManager

store := BucketCertStore
client := CertClient --server-url="https://iot-cert.hexe.monster"
manager := CertManager --client=client --store=store
bundle := manager.ensure-certificate --current-ip=local-ip
tls-cert := bundle.to-tls-certificate
```
