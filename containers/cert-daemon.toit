// Install as a persistent background container on ESP32:
//   jag container install cert-daemon containers/cert-daemon.toit

import cert-client show CertServiceDaemon

main:
  daemon := CertServiceDaemon
  daemon.run-daemon --check-interval=daemon.configured-check-interval
