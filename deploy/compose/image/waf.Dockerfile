FROM gcr.io/distroless/cc-debian13:nonroot@sha256:cb87acc574abe719b6e5c547384defa2f7b1f24af9605d3f618cf852495d8be2
COPY --chown=0:0 caddy /usr/bin/caddy
COPY --chown=0:0 ostyr-waf /usr/local/bin/ostyr-waf
COPY --chown=0:0 bootstrap.json /etc/ostyr-waf/bootstrap.json
COPY --chown=61183:61183 admin-state/ /var/lib/ostyr-waf-admin/
COPY --chown=61183:61183 waf-state/ /var/lib/ostyr-waf/
USER 61183:61183
