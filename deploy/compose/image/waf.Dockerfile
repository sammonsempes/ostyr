FROM gcr.io/distroless/cc-debian13:nonroot@sha256:cb87acc574abe719b6e5c547384defa2f7b1f24af9605d3f618cf852495d8be2 AS ca-bundle
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS caddy-build
COPY --from=ca-bundle /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY go.tar.gz /tmp/go.tar.gz
COPY caddy-build/ /build/src/
RUN mkdir /opt/go /out && tar -xzf /tmp/go.tar.gz -C /opt/go --strip-components=1 && bash /build/src/build-caddy.sh /opt/go /build/work /out/caddy
RUN chmod 0755 /out/caddy && echo "29c2ac25630999dd7c802356eb0f2c071afe6e3c74ba5388ddd5bdd2b94bc4c9  /out/caddy" | sha256sum --check -
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:cb87acc574abe719b6e5c547384defa2f7b1f24af9605d3f618cf852495d8be2
COPY --from=caddy-build --chown=0:0 /out/caddy /usr/bin/caddy
COPY --chown=0:0 ostyr-waf /usr/local/bin/ostyr-waf
COPY --chown=0:0 ostyr-healthcheck /usr/local/bin/ostyr-healthcheck
COPY --chown=0:0 bootstrap.json /etc/ostyr-waf/bootstrap.json
COPY --chown=61183:61183 admin-state/ /var/lib/ostyr-waf-admin/
COPY --chown=61183:61183 waf-state/ /var/lib/ostyr-waf/
USER 61183:61183
