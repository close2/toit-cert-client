// Copyright (C) 2026 Contributors.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import cert-service show CertificateInfo CertificateServiceProviderBase
import net

import .cert-client show BucketCertStore CertClient CertManager CertStore

/**
Background Toit service container daemon wrapping $CertManager.

Exposes the shared `cert-service` IPC interface so consumer containers on the ESP32
can retrieve and watch for renewed TLS certificates without importing HTTP/root CA stacks.
*/
class CertServiceDaemon extends CertificateServiceProviderBase:
  store/CertStore
  server-url_/string?
  token_/string?
  wildcard_/bool?
  renew-before_/Duration?
  local-ip-override_/string?
  trust-roots_/List?
  spki-pins_/List

  constructor
      --.store=(BucketCertStore)
      --server-url/string?=null
      --token/string?=null
      --wildcard/bool?=null
      --renew-before/Duration?=(Duration --h=(30 * 24))
      --local-ip-override/string?=null
      --trust-roots/List?=null
      --spki-pins/List=[]
      --root-certificates/List=[]
      --install-common-roots/bool=false:
    server-url_ = server-url
    token_ = token
    wildcard_ = wildcard
    renew-before_ = renew-before
    local-ip-override_ = local-ip-override
    trust-roots_ = CertClient.resolve-trust-roots_ trust-roots root-certificates
    spki-pins_ = spki-pins
    if token_:
      store.set-token token_
    super "cert-client-daemon" --major=1 --minor=0

  effective-server-url_ -> string?:
    if server-url_: return server-url_
    cfg := store.get-config
    if cfg:
      u := cfg.get "server_url"
      if u: return u as string
    return null

  effective-wildcard_ -> bool:
    if wildcard_ != null: return wildcard_ as bool
    cfg := store.get-config
    if cfg:
      w := cfg.get "wildcard"
      if w != null: return w as bool
    return false

  effective-renew-before_ -> Duration:
    cfg := store.get-config
    if cfg:
      s := cfg.get "renew_before_s"
      if s != null: return Duration --s=(s as int)
    return renew-before_ or (Duration --h=(30 * 24))

  configured-check-interval -> Duration:
    cfg := store.get-config
    if cfg:
      s := cfg.get "check_interval_s"
      if s != null: return Duration --s=(s as int)
    return Duration --m=10

  load-initial -> CertificateInfo?:
    bundle := store.get-bundle
    if not bundle: return null
    if Time.now.s-since-epoch >= bundle.expires-at: return null
    return bundle.to-certificate-info

  is-configured -> bool:
    url := effective-server-url_
    if not url: return false
    if store.get-token: return true
    cfg := store.get-config
    if cfg and (cfg.get "admin_token"): return true
    return false

  apply-config config/Map -> none:
    merged := {:}
    existing := store.get-config
    if existing:
      existing.do: | k v | merged[k] = v
    config.do: | k v | merged[k] = v

    tok := config.get "token"
    if tok:
      store.set-token (tok as string)
      merged.remove "admin_token"
    store.set-config merged

  perform-sync --force-renew/bool=false -> CertificateInfo:
    server-url := effective-server-url_
    if not server-url: throw "CERT_DAEMON_NOT_CONFIGURED"

    cfg := store.get-config
    admin-token/string? := cfg ? (cfg.get "admin_token") : null
    ip-override/string? := local-ip-override_ or (cfg ? (cfg.get "ip") : null)

    current-ip := ip-override
    if not current-ip:
      network := net.open
      try:
        current-ip = network.address.stringify
      finally:
        network.close

    manager := CertManager.ephemeral
        --server-url=server-url
        --store=store
        --trust-roots=trust-roots_
        --spki-pins=spki-pins_

    bundle := manager.ensure-certificate
        --current-ip=current-ip
        --wildcard=effective-wildcard_
        --renew-before=effective-renew-before_
        --force-renew=force-renew
        --admin-token=admin-token

    // Drop any one-time admin_token once a device token has been persisted.
    if admin-token and store.get-token and cfg:
      cleaned := cfg.copy
      cleaned.remove "admin_token"
      store.set-config cleaned

    return bundle.to-certificate-info
