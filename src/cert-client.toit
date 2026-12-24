// Copyright (C) 2026 Contributors.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import cert-service show CERT-SERVICE-SELECTOR CertificateInfo CertificateServiceClient CertificateSubscription
import encoding.json
import https-client
import net
import system.storage
import tls13

import .daemon show CertServiceDaemon

export CERT-SERVICE-SELECTOR CertificateInfo CertificateServiceClient CertificateSubscription CertServiceDaemon

/**
Registration credentials returned by the certificate provider.
*/
class Registration:
  hostname/string
  username/string
  token/string
  subdomain/string
  fulldomain/string
  wildcard/bool

  constructor
      --.hostname
      --.username
      --.token
      --.subdomain
      --.fulldomain
      --.wildcard=false:

  static from-json data/Map -> Registration:
    return Registration
        --hostname=data["hostname"]
        --username=data["username"]
        --token=data["password"]
        --subdomain=data["subdomain"]
        --fulldomain=data["fulldomain"]
        --wildcard=(data.get "wildcard" --if-absent=: false)

/**
Retrieved certificate chain, private key, and metadata.
*/
class CertificateBundle:
  hostname/string
  cert-pem/string
  key-pem/string
  expires-at/int
  wildcard/bool
  ip/string

  constructor
      --.hostname
      --.cert-pem
      --.key-pem
      --.expires-at
      --.wildcard
      --.ip:

  /**
  Converts this bundle into a $tls13.CertificateChain ready for `tls13.ServerSocket`
  or `https-server.Server`.
  */
  to-tls13-certificate -> tls13.CertificateChain:
    return tls13.CertificateChain.from-pem --pem-chain=cert-pem --private-key=key-pem

  /**
  Converts this bundle into a $CertificateInfo for inter-container IPC transfer.
  */
  to-certificate-info -> CertificateInfo:
    return CertificateInfo
        --hostname=hostname
        --cert-pem=cert-pem
        --key-pem=key-pem
        --expires-at=expires-at
        --wildcard=wildcard
        --ip=ip

  static from-certificate-info info/CertificateInfo -> CertificateBundle:
    return CertificateBundle
        --hostname=info.hostname
        --cert-pem=info.cert-pem
        --key-pem=info.key-pem
        --expires-at=info.expires-at
        --wildcard=info.wildcard
        --ip=info.ip

  to-map -> Map:
    return {
      "hostname": hostname,
      "cert_pem": cert-pem,
      "key_pem": key-pem,
      "expires_at": expires-at,
      "wildcard": wildcard,
      "ip": ip,
    }

  static from-map data/Map -> CertificateBundle:
    return CertificateBundle
        --hostname=data["hostname"]
        --cert-pem=data["cert_pem"]
        --key-pem=data["key_pem"]
        --expires-at=data["expires_at"]
        --wildcard=data["wildcard"]
        --ip=data["ip"]

/**
Persistence interface for storing the device token, daemon configuration, and cached certificate bundle.
*/
interface CertStore:
  get-token -> string?
  set-token token/string -> none
  get-config -> Map?
  set-config config/Map -> none
  get-bundle -> CertificateBundle?
  set-bundle bundle/CertificateBundle -> none
  update-bundle-ip ip/string --wildcard/bool?=null -> CertificateBundle?
  clear -> none

/**
Flash-backed persistence using Toit's `system.storage.Bucket`.

Stores `meta`, `cert`, `key`, `token`, and `cfg` in separate keys so IP-only updates
only rewrite the small `meta` entry (~80 bytes) instead of rewriting PEM blobs.
*/
class BucketCertStore implements CertStore:
  static DEFAULT-PATH ::= "flash:cert-client/state"
  static KEY-CONFIG_  ::= "cfg"
  static KEY-TOKEN_   ::= "token"
  static KEY-META_    ::= "meta"
  static KEY-CERT_    ::= "cert"
  static KEY-KEY_     ::= "key"
  static KEY-LEGACY_  ::= "bundle"

  bucket_/storage.Bucket

  constructor --path/string=DEFAULT-PATH:
    bucket_ = storage.Bucket.open path

  get-token -> string?:
    tok := bucket_.get KEY-TOKEN_
    if tok: return tok as string
    cfg := get-config
    if cfg:
      cfg-tok := cfg.get "token"
      if cfg-tok: return cfg-tok as string
    return null

  set-token token/string -> none:
    bucket_[KEY-TOKEN_] = token

  get-config -> Map?:
    raw := bucket_.get KEY-CONFIG_
    if not raw: return null
    return raw as Map

  set-config config/Map -> none:
    bucket_[KEY-CONFIG_] = config

  get-bundle -> CertificateBundle?:
    meta := bucket_.get KEY-META_
    cert := bucket_.get KEY-CERT_
    key := bucket_.get KEY-KEY_
    if meta and cert and key:
      m := meta as Map
      return CertificateBundle
          --hostname=(m["hostname"] as string)
          --cert-pem=(cert as string)
          --key-pem=(key as string)
          --expires-at=(m["expires_at"] as int)
          --wildcard=(m["wildcard"] as bool)
          --ip=(m["ip"] as string)
    legacy := bucket_.get KEY-LEGACY_
    if not legacy: return null
    return CertificateBundle.from-map (legacy as Map)

  set-bundle bundle/CertificateBundle -> none:
    // The meta entry is missing while the other ones are replaced. If this is
    // interrupted (by a power loss or a full flash) there is no bundle, and
    // not a certificate with the wrong key or the wrong expiration date.
    bucket_.remove KEY-LEGACY_
    bucket_.remove KEY-META_
    bucket_[KEY-CERT_] = bundle.cert-pem
    bucket_[KEY-KEY_] = bundle.key-pem
    bucket_[KEY-META_] = {
      "hostname": bundle.hostname,
      "expires_at": bundle.expires-at,
      "wildcard": bundle.wildcard,
      "ip": bundle.ip,
    }

  update-bundle-ip ip/string --wildcard/bool?=null -> CertificateBundle?:
    existing := get-bundle
    if not existing: return null
    next-wildcard := wildcard == null ? existing.wildcard : wildcard
    if existing.ip == ip and existing.wildcard == next-wildcard:
      return existing
    if bucket_.get KEY-META_:
      bucket_[KEY-META_] = {
        "hostname": existing.hostname,
        "expires_at": existing.expires-at,
        "wildcard": next-wildcard,
        "ip": ip,
      }
      return CertificateBundle
          --hostname=existing.hostname
          --cert-pem=existing.cert-pem
          --key-pem=existing.key-pem
          --expires-at=existing.expires-at
          --wildcard=next-wildcard
          --ip=ip
    updated := CertificateBundle
        --hostname=existing.hostname
        --cert-pem=existing.cert-pem
        --key-pem=existing.key-pem
        --expires-at=existing.expires-at
        --wildcard=next-wildcard
        --ip=ip
    set-bundle updated
    return updated

  clear -> none:
    bucket_.remove KEY-CONFIG_
    bucket_.remove KEY-TOKEN_
    bucket_.remove KEY-META_
    bucket_.remove KEY-CERT_
    bucket_.remove KEY-KEY_
    bucket_.remove KEY-LEGACY_

  close -> none:
    bucket_.close

/**
In-memory persistence store for testing or ephemeral runs.
*/
class MemoryCertStore implements CertStore:
  token_/string? := null
  config_/Map? := null
  bundle_/CertificateBundle? := null
  meta-write-count/int := 0
  full-bundle-write-count/int := 0

  constructor --token/string?=null --bundle/CertificateBundle?=null --config/Map?=null:
    token_ = token
    bundle_ = bundle
    config_ = config

  get-token -> string?:
    if token_: return token_
    if config_:
      t := config_.get "token"
      if t: return t as string
    return null

  set-token token/string -> none: token_ = token
  get-config -> Map?: return config_
  set-config config/Map -> none: config_ = config
  get-bundle -> CertificateBundle?: return bundle_

  set-bundle bundle/CertificateBundle -> none:
    full-bundle-write-count++
    bundle_ = bundle

  update-bundle-ip ip/string --wildcard/bool?=null -> CertificateBundle?:
    if not bundle_: return null
    next-wildcard := wildcard == null ? bundle_.wildcard : wildcard
    meta-write-count++
    bundle_ = CertificateBundle
        --hostname=bundle_.hostname
        --cert-pem=bundle_.cert-pem
        --key-pem=bundle_.key-pem
        --expires-at=bundle_.expires-at
        --wildcard=next-wildcard
        --ip=ip
    return bundle_

  clear -> none:
    token_ = null
    config_ = null
    bundle_ = null

/**
HTTPS client for interacting with `cert-provider-for-lan` over pure-Toit TLS 1.3 (`tls13`).
*/
class CertClient:
  server-url/string
  network_/net.Client
  http-client_/https-client.Client
  owns-network_/bool

  /**
  Creates a new client pointing at $server-url (e.g. `https://iot-cert.hexe.monster`).

  Defaults to curated Web PKI trust anchors (`tls13.WEB-PKI-TRUST-ANCHORS`). Pass
  $trust-roots (`List` of `tls13.TrustAnchor` or PEM/DER certificates) or
  $spki-pins for custom CAs or certificate pinning. Plain `http://` URLs are
  automatically permitted when $server-url starts with `"http://"`.
  */
  constructor --.server-url
      --network/net.Client?=null
      --trust-roots/List?=null
      --spki-pins/List=[]
      --root-certificates/List=[]
      --install-common-roots/bool=false:
    server-url = server-url.trim --right "/"
    resolved-roots := resolve-trust-roots_ trust-roots root-certificates
    owns-network_ = network == null
    network_ = network ? network : net.open
    allow-http := server-url.starts-with "http://"
    http-client_ = https-client.Client network_
        --trust-roots=resolved-roots
        --spki-pins=spki-pins
        --allow-http=allow-http

  close -> none:
    http-client_.close
    if owns-network_:
      network_.close

  /**
  Registers a LAN IP with the server and returns the one-time $Registration credentials.
  */
  register -> Registration
      --ip/string
      --admin-token/string?=null
      --wildcard/bool=false:
    headers := https-client.Headers
    if admin-token:
      headers.set "Authorization" "Bearer $admin-token"
    resp := http-client_.post-json {
      "ip": ip,
      "wildcard": wildcard,
    } --uri="$server-url/register" --headers=headers
    data := decode-json-response_ resp --expected-statuses=[200, 201]
    return Registration.from-json data

  /**
  Fetches (or triggers issuance of) the HTTPS certificate bundle for the device token.
  Automatically polls if the server responds with `202 Accepted`.
  */
  fetch-certificate -> CertificateBundle
      --token/string
      --ip/string?=null
      --wildcard/bool?=null
      --force-renew/bool=false
      --max-polls/int=15:
    headers := https-client.Headers
    headers.set "Authorization" "Bearer $token"

    params := []
    if ip: params.add "ip=$ip"
    if wildcard != null: params.add "wildcard=$wildcard"
    if force-renew: params.add "force_renew=true"
    query := params.is-empty ? "" : "?$(params.join "&")"
    uri := "$server-url/v1/cert$query"

    for attempt := 0; attempt < max-polls; attempt++:
      resp := http-client_.get --uri=uri --headers=headers
      if resp.status-code == 200:
        data := decode-json-response_ resp --expected-statuses=[200]
        return CertificateBundle.from-map data
      if resp.status-code == 202:
        retry-after := 10
        raw-retry := resp.headers.single "Retry-After"
        if raw-retry:
          catch: retry-after = max 1 (int.parse raw-retry)
        resp.drain
        sleep --ms=(retry-after * 1000)
        continue
      err-body := resp.read-all.to-string-non-throwing
      throw "CERT_FETCH_FAILED: HTTP $resp.status-code $err-body"

    throw "CERT_FETCH_TIMEOUT"

  /**
  Updates the LAN IP (and optionally wildcard flag) in DNS without re-fetching the certificate.
  */
  update-ip -> none
      --token/string
      --ip/string
      --wildcard/bool?=null:
    headers := https-client.Headers
    headers.set "Authorization" "Bearer $token"
    body := { "ip": ip }
    if wildcard != null: body["wildcard"] = wildcard
    resp := http-client_.put-json body --uri="$server-url/v1/ip" --headers=headers
    decode-json-response_ resp --expected-statuses=[200]

  /**
  Deletes the device's account and Cloudflare DNS records from `cert-provider-for-lan`.
  */
  delete-account --token/string -> none:
    headers := https-client.Headers
    headers.set "Authorization" "Bearer $token"
    resp := http-client_.delete --uri="$server-url/v1/account" --headers=headers
    decode-json-response_ resp --expected-statuses=[200]

  static decode-json-response_ resp/https-client.Response --expected-statuses/List -> Map:
    bytes := resp.read-all
    if not expected-statuses.contains resp.status-code:
      throw "HTTP_ERROR: $resp.status-code $(bytes.to-string-non-throwing)"
    return (json.decode bytes) as Map

  static resolve-trust-roots_ trust-roots/List? legacy-roots/List -> List?:
    if trust-roots: return normalize-anchors_ trust-roots
    if not legacy-roots.is-empty: return normalize-anchors_ legacy-roots
    return null

  static normalize-anchors_ items/List -> List:
    out := []
    items.do: | item |
      if item is tls13.TrustAnchor:
        out.add item
      else if item is string:
        out.add-all (tls13.TrustAnchor.list-from-pem (item as string))
      else if item is ByteArray:
        out.add (tls13.TrustAnchor.from-der (item as ByteArray))
      else:
        throw "INVALID_ARGUMENT: trust root must be TrustAnchor, PEM string, or DER ByteArray"
    return out

/**
High-level certificate lifecycle manager for ESP32 devices.

Works both with a caller-owned $CertClient (for direct single-container use) and
ephemerally via $CertManager.ephemeral (opening network/HTTPS only when needed).
*/
class CertManager:
  client_/CertClient?
  store/CertStore
  server-url_/string?
  trust-roots_/List?
  spki-pins_/List

  constructor --client/CertClient --.store:
    client_ = client
    server-url_ = null
    trust-roots_ = null
    spki-pins_ = []

  /**
  Creates a manager that opens `net.open` and `CertClient` only when a registration,
  IP update, or certificate fetch is actually required, closing them immediately afterwards.
  */
  constructor.ephemeral --server-url/string --.store
      --trust-roots/List?=null
      --spki-pins/List=[]
      --root-certificates/List=[]
      --install-common-roots/bool=false:
    client_ = null
    server-url_ = server-url
    trust-roots_ = CertClient.resolve-trust-roots_ trust-roots root-certificates
    spki-pins_ = spki-pins

  /**
  Ensures the device has a valid certificate bundle stored for $current-ip.
  If no token is stored yet, optionally registers automatically using $admin-token.
  */
  ensure-certificate -> CertificateBundle
      --current-ip/string
      --wildcard/bool=false
      --renew-before/Duration=(Duration --h=(30 * 24))
      --force-renew/bool=false
      --admin-token/string?=null:
    token := store.get-token
    if not token:
      return with-client_: | client/CertClient |
        reg := client.register --ip=current-ip --admin-token=admin-token --wildcard=wildcard
        store.set-token reg.token
        fresh := client.fetch-certificate
            --token=reg.token
            --ip=current-ip
            --wildcard=wildcard
            --force-renew=force-renew
        store.set-bundle fresh
        return fresh

    now-s := Time.now.s-since-epoch
    cached := store.get-bundle
    if not force-renew and cached:
      not-expiring-soon := now-s < cached.expires-at - renew-before.in-s
      wildcard-satisfied := (not wildcard) or cached.wildcard
      if not-expiring-soon and wildcard-satisfied:
        if cached.ip != current-ip:
          with-client_: | client/CertClient |
            client.update-ip --token=token --ip=current-ip --wildcard=(wildcard ? true : null)
          return (store.update-bundle-ip current-ip) as CertificateBundle
        return cached

    return with-client_: | client/CertClient |
      fresh := client.fetch-certificate
          --token=token
          --ip=current-ip
          --wildcard=wildcard
          --force-renew=force-renew
      store.set-bundle fresh
      return fresh

  with-client_ [block] -> any:
    if client_:
      return block.call client_
    if not server-url_:
      throw "MISSING_SERVER_URL"
    client := CertClient
        --server-url=server-url_
        --trust-roots=trust-roots_
        --spki-pins=spki-pins_
    try:
      return block.call client
    finally:
      client.close
