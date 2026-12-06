// Provisioning helper for `cert-daemon` container.
//
// Usage (push an already-registered device token):
//   jag run tools/provision.toit -- --server-url=https://iot-cert.hexe.monster --token=<TOKEN> [--wildcard]
//
// Or register on-device with a one-time admin token (admin token is discarded after registration):
//   jag run tools/provision.toit -- --server-url=https://iot-cert.hexe.monster --admin-token=<ADMIN_TOKEN> --ip=192.168.1.50 [--wildcard]

import cert-client show BucketCertStore
import cert-service show CertificateServiceClient

main args/List:
  server-url/string? := null
  token/string? := null
  admin-token/string? := null
  ip/string? := null
  wildcard := false

  args.do: | arg/string |
    if arg.starts-with "--server-url=": server-url = arg[13..]
    else if arg.starts-with "--token=": token = arg[8..]
    else if arg.starts-with "--admin-token=": admin-token = arg[14..]
    else if arg.starts-with "--ip=": ip = arg[5..]
    else if arg == "--wildcard": wildcard = true

  if not server-url or (not token and not admin-token):
    throw "Required: --server-url=<URL> and either --token=<TOKEN> or --admin-token=<ADMIN_TOKEN>"

  cfg := {
    "server_url": server-url,
    "wildcard": wildcard,
  }
  if token: cfg["token"] = token
  if admin-token: cfg["admin_token"] = admin-token
  if ip: cfg["ip"] = ip

  client := (CertificateServiceClient).open --timeout=(Duration --s=2) --if-absent=: null
  if client:
    try:
      client.configure cfg
      print "Configured running cert-daemon container; waiting for initial certificate..."
      info := client.get-certificate --wait=true
      if info:
        print "Provisioned certificate for https://$info.hostname ($info.ip)"
    finally:
      client.close
  else:
    store := BucketCertStore
    store.set-config cfg
    if token: store.set-token token
    store.close
    print "Saved configuration directly to flash bucket ($BucketCertStore.DEFAULT-PATH)."
