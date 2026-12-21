FROM gcr.io/distroless/cc-debian13:nonroot@sha256:cb87acc574abe719b6e5c547384defa2f7b1f24af9605d3f618cf852495d8be2 AS ca-bundle
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
COPY --from=ca-bundle /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY crowdsec.deb data-files.sha256 hub-baseline.raw hub-tree.tar /tmp/
RUN echo "d534ad21e6eed3d82a8fd748fa19f34970e95bfccd99735c0ebebcbad1e6366e  /tmp/crowdsec.deb" | sha256sum --check - && mkdir /tmp/deb && dpkg-deb -x /tmp/crowdsec.deb /tmp/deb && cp -a /tmp/deb/usr/bin/. /usr/bin/ && mkdir -p /usr/lib/crowdsec /etc/crowdsec && cp -a /tmp/deb/usr/lib/crowdsec/. /usr/lib/crowdsec/ && cp -a /tmp/deb/etc/crowdsec/. /etc/crowdsec/ && rm -rf /tmp/deb /tmp/crowdsec.deb
COPY --chown=0:0 config/config.yaml config/profiles.yaml config/console.yaml /etc/crowdsec/
RUN rm -f /etc/crowdsec/online_api_credentials.yaml /etc/crowdsec/acquis.yaml && mkdir -p /var/lib/crowdsec/data
RUN echo "5c1160c656454c03a1c61152de5e8313af76bacb009c37d8e72203c1da6b660a  /tmp/hub-tree.tar" | sha256sum --check - && tar -x -C / -f /tmp/hub-tree.tar && rm /tmp/hub-tree.tar && echo "abc4bde160ca96f202587b80c4d85ca915804660aa0717013379bbcfca68e5ce  /etc/crowdsec/hub/.index.json" | sha256sum --check -
RUN cscli collections install crowdsecurity/appsec-generic-rules crowdsecurity/appsec-crs-inband crowdsecurity/appsec-virtual-patching crowdsecurity/base-http-scenarios crowdsecurity/http-cve crowdsecurity/http-dos crowdsecurity/http-extended-context crowdsecurity/caddy
RUN cscli hub list -o raw | diff -u /tmp/hub-baseline.raw - && rm /tmp/hub-baseline.raw
RUN { find /var/lib/crowdsec/data -type f -print0; find /etc/crowdsec/hub -type f ! -name .index.json ! -name '*.yaml' ! -name '*.yml' -print0; } | sort -z | xargs -0 sha256sum | diff -u /tmp/data-files.sha256 - && rm /tmp/data-files.sha256 && chmod -R u=rwX,go=rX /etc/crowdsec/hub /var/lib/crowdsec/data
COPY --chown=0:0 config/appsec.yaml config/caddy.yaml config/caddy-own.yaml /etc/crowdsec/acquis.d/
COPY --chown=0:0 config/non-syslog.yaml /etc/crowdsec/parsers/s00-raw/non-syslog.yaml
RUN chmod 0644 /etc/crowdsec/config.yaml /etc/crowdsec/profiles.yaml /etc/crowdsec/console.yaml /etc/crowdsec/acquis.d/appsec.yaml /etc/crowdsec/acquis.d/caddy.yaml /etc/crowdsec/acquis.d/caddy-own.yaml /etc/crowdsec/parsers/s00-raw/non-syslog.yaml
RUN groupadd --gid 61182 crowdsec && useradd --system --uid 61182 --gid 61182 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin crowdsec && install -d -m 0700 -o 61182 -g 61182 /var/lib/ostyr-crowdsec-state/db && install -d -m 0750 -o 61182 -g 61183 /var/lib/ostyr-crowdsec-state/bouncer && chmod 2750 /var/lib/ostyr-crowdsec-state/bouncer && install -d -m 0750 -o 61182 -g 61183 /var/lib/ostyr-crowdsec-state/bouncer-own && chmod 2750 /var/lib/ostyr-crowdsec-state/bouncer-own
USER 61182:61182
CMD ["/usr/bin/crowdsec", "-c", "/etc/crowdsec/config.yaml"]
