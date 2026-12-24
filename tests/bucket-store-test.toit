// Copyright (C) 2026 Contributors.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.
//
// Tests that an interrupted write of the certificate bundle is detected.

import cert-client show BucketCertStore CertificateBundle
import expect show *
import system.api.storage show StorageService
import system.services show ServiceHandler ServiceProvider

/** A storage service that keeps one bucket in memory. */
class FakeStorage extends ServiceProvider implements ServiceHandler:
  values/Map ::= {:}
  /** The number of writes until the storage fails. Never fails if null. */
  remaining-writes/int? := null

  constructor:
    super "test/storage" --major=1 --minor=0
    // Preferred over the storage service of the host.
    provides StorageService.SELECTOR --handler=this
        --priority=ServiceProvider.PRIORITY-PREFERRED

  handle index/int arguments/any --gid/int --client/int -> any:
    if index == StorageService.BUCKET-OPEN-INDEX: return 1
    key := arguments[1]
    if index == StorageService.BUCKET-GET-INDEX: return values.get key
    if remaining-writes:
      if remaining-writes == 0: throw "OUT_OF_SPACE"
      remaining-writes--
    if index == StorageService.BUCKET-SET-INDEX: values[key] = arguments[2]
    else if index == StorageService.BUCKET-REMOVE-INDEX: values.remove key
    else: unreachable
    return null

bundle n/int -> CertificateBundle:
  return CertificateBundle
      --hostname="host"
      --cert-pem="cert-$n"
      --key-pem="key-$n"
      --expires-at=n
      --wildcard=false
      --ip="192.168.1.2"

main:
  storage := FakeStorage
  storage.install
  store := BucketCertStore
  for writes := 0; true; writes++:
    storage.remaining-writes = null
    store.set-bundle (bundle 1)
    storage.remaining-writes = writes
    exception := catch: store.set-bundle (bundle 2)
    stored := store.get-bundle
    if not exception:
      expect-equals "cert-2" stored.cert-pem
      break
    expect-equals "OUT_OF_SPACE" exception
    // All parts must be from the same bundle.
    if stored:
      expect-equals "cert-$stored.expires-at" stored.cert-pem
      expect-equals "key-$stored.expires-at" stored.key-pem
  storage.uninstall
