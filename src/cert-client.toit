// Copyright (C) 2026 Contributors.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import certificate-roots
import encoding.json
import http
import net
import net.x509
import system.storage
import tls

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
  Converts this bundle into a $tls.Certificate ready for $tls.Socket.server or HTTPS servers.
  */
  to-tls-certificate -> tls.Certificate:
    parsed := x509.Certificate.parse cert-pem
    return tls.Certificate parsed key-pem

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
Persistence interface for storing the device token and cached certificate bundle.
*/
interface CertStore:
  get-token -> string?
  set-token token/string -> none
  get-bundle -> CertificateBundle?
  set-bundle bundle/CertificateBundle -> none
  clear -> none

/**
Flash-backed persistence using Toit's `system.storage.Bucket`.
*/
class BucketCertStore implements CertStore:
  static KEY-TOKEN_  ::= "token"
  static KEY-BUNDLE_ ::= "bundle"

  bucket_/storage.Bucket

  constructor --path/string="flash:cert-client/state":
    bucket_ = storage.Bucket.open path

  get-token -> string?:
    return bucket_.get KEY-TOKEN_

  set-token token/string -> none:
    bucket_[KEY-TOKEN_] = token

  get-bundle -> CertificateBundle?:
    raw := bucket_.get KEY-BUNDLE_
    if not raw: return null
    return CertificateBundle.from-map (raw as Map)

  set-bundle bundle/CertificateBundle -> none:
    bucket_[KEY-BUNDLE_] = bundle.to-map

  clear -> none:
    bucket_.remove KEY-TOKEN_
    bucket_.remove KEY-BUNDLE_

  close -> none:
    bucket_.close

/**
In-memory persistence store for testing or ephemeral runs.
*/
class MemoryCertStore implements CertStore:
  token_/string? := null
  bundle_/CertificateBundle? := null

  constructor --token/string?=null --bundle/CertificateBundle?=null:
    token_ = token
    bundle_ = bundle

  get-token -> string?: return token_
  set-token token/string -> none: token_ = token
  get-bundle -> CertificateBundle?: return bundle_
  set-bundle bundle/CertificateBundle -> none: bundle_ = bundle
  clear -> none:
    token_ = null
    bundle_ = null

/**
HTTP client for interacting with `cert-provider-for-toit`.
*/
class CertClient:
  server-url/string
  network_/net.Client
  http-client_/http.Client
  owns-network_/bool

  static common-roots-installed_/bool := false

  /**
  Creates a new client pointing at $server-url (e.g. `https://iot-cert.hexe.monster`).
  */
  constructor --.server-url
      --network/net.Client?=null
      --root-certificates/List=[]
      --install-common-roots/bool=true:
    server-url = server-url.trim --right "/"
    if install-common-roots and not common-roots-installed_:
      certificate-roots.install-common-trusted-roots
      common-roots-installed_ = true
    owns-network_ = network == null
    network_ = network ? network : net.open
    http-client_ = http.Client network_ --root-certificates=root-certificates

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
    headers := http.Headers
    if admin-token:
      headers.set "Authorization" "Bearer $admin-token"
    payload := json.encode {
      "ip": ip,
      "wildcard": wildcard,
    }
    resp := http-client_.request http.POST payload
        --uri="$server-url/register"
        --headers=headers
        --content-type="application/json"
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
    headers := http.Headers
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
      err-body := resp.body.read-all.to-string-non-throwing
      throw "CERT_FETCH_FAILED: HTTP $resp.status-code $err-body"

    throw "CERT_FETCH_TIMEOUT"

  /**
  Updates the LAN IP (and optionally wildcard flag) in DNS without re-fetching the certificate.
  */
  update-ip -> none
      --token/string
      --ip/string
      --wildcard/bool?=null:
    headers := http.Headers
    headers.set "Authorization" "Bearer $token"
    body := { "ip": ip }
    if wildcard != null: body["wildcard"] = wildcard
    resp := http-client_.request http.PUT (json.encode body)
        --uri="$server-url/v1/ip"
        --headers=headers
        --content-type="application/json"
    decode-json-response_ resp --expected-statuses=[200]

  static decode-json-response_ resp/http.Response --expected-statuses/List -> Map:
    bytes := resp.body.read-all
    if not expected-statuses.contains resp.status-code:
      throw "HTTP_ERROR: $resp.status-code $(bytes.to-string-non-throwing)"
    return (json.decode bytes) as Map

/**
High-level certificate lifecycle manager for ESP32 devices.

Checks cached expiration and IP changes, performing lightweight IP updates when
the cached certificate is still valid and only fetching a new certificate near expiry
or when upgrading to a wildcard certificate.
*/
class CertManager:
  client/CertClient
  store/CertStore

  constructor --.client --.store:

  /**
  Ensures the device has a valid certificate bundle stored for $current-ip.
  If no token is stored yet, optionally registers automatically using $admin-token.
  */
  ensure-certificate -> CertificateBundle
      --current-ip/string
      --wildcard/bool=false
      --renew-before/Duration=(Duration --h=(30 * 24))
      --admin-token/string?=null:
    token := store.get-token
    if not token:
      reg := client.register --ip=current-ip --admin-token=admin-token --wildcard=wildcard
      token = reg.token
      store.set-token token

    now-s := Time.now.s-since-epoch
    cached := store.get-bundle
    if cached:
      not-expiring-soon := now-s < cached.expires-at - renew-before.in-s
      wildcard-satisfied := (not wildcard) or cached.wildcard
      if not-expiring-soon and wildcard-satisfied:
        if cached.ip != current-ip:
          client.update-ip --token=token --ip=current-ip --wildcard=(wildcard ? true : null)
          updated := CertificateBundle
              --hostname=cached.hostname
              --cert-pem=cached.cert-pem
              --key-pem=cached.key-pem
              --expires-at=cached.expires-at
              --wildcard=cached.wildcard
              --ip=current-ip
          store.set-bundle updated
          return updated
        return cached

    fresh := client.fetch-certificate --token=token --ip=current-ip --wildcard=wildcard
    store.set-bundle fresh
    return fresh
