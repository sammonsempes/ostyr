FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS prlimit-source
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:cb87acc574abe719b6e5c547384defa2f7b1f24af9605d3f618cf852495d8be2
COPY --from=prlimit-source /usr/bin/prlimit /usr/bin/prlimit
COPY --from=prlimit-source /usr/lib/x86_64-linux-gnu/libsmartcols.so.1 /usr/lib/x86_64-linux-gnu/libsmartcols.so.1
COPY --chown=65532:65532 ostyr-platform ostyr-web-ui ostyr-playbooks ostyr-event-gateway ostyr-relay ostyr-siem-ingest ostyr-metrics-ingest ostyr-metric-alerts ostyr-detect ostyr-certs ostyr-grc ostyr-attack-paths ostyr-hunt ostyr-oncall ostyr-passkey-enrol ostyr-synthetic ostyr-status-page ostyr-sla-report ostyr-vuln ostyr-intel ostyr-netdev-sync /usr/local/bin/
COPY --chown=0:0 ostyr-healthcheck /usr/local/bin/
COPY --chown=65532:65532 state/ /var/lib/ostyr/
COPY --chown=65533:65533 playbooks-state/ /var/lib/ostyr-playbooks/
COPY --chown=65534:65534 gateway-state/ /var/lib/ostyr-gateway/
COPY --chown=65531:65531 relay-state/ /var/lib/ostyr-relay/
COPY --chown=65529:65529 siem-state/ /var/lib/ostyr-siem/
COPY --chown=65528:65528 metrics-state/ /var/lib/ostyr-metrics/
COPY --chown=65527:65527 metric-alerts-state/ /var/lib/ostyr-metric-alerts/
COPY --chown=65526:65526 detection-state/ /var/lib/ostyr-detection/
COPY --chown=65524:65524 certs-state/ /var/lib/ostyr-certs/
COPY --chown=65523:65523 grc-state/ /var/lib/ostyr-grc/
COPY --chown=65522:65522 attack-paths-state/ /var/lib/ostyr-attack-paths/
COPY --chown=65521:65521 hunt-state/ /var/lib/ostyr-hunt/
COPY --chown=65520:65520 oncall-state/ /var/lib/ostyr-oncall/
COPY --chown=65532:65532 passkey-state/ /var/lib/ostyr-passkey-enrol/
COPY --chown=61181:61181 synthetic-state/ /var/lib/ostyr-synthetic/
COPY --chown=61180:61180 status-state/ /var/lib/ostyr-status-page/
COPY --chown=61179:61179 sla-state/ /var/lib/ostyr-sla/
COPY --chown=61178:61178 vuln-state/ /var/lib/ostyr-vuln/
COPY --chown=61170:61170 intel-state/ /var/lib/ostyr-intel/
USER 65532:65532
EXPOSE 8443 9443
CMD ["/usr/local/bin/ostyr-platform", "/etc/ostyr/module.yaml"]
