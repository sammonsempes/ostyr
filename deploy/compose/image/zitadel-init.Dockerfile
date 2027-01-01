FROM postgres:16@sha256:dd2bf3ce2dc83a81674cf7f217fcfd8a5009a4b325dda5b843bfee82a06cff6f
RUN rm -f /etc/apt/sources.list.d/pgdg.list && apt-get update && apt-get install --yes --no-install-recommends curl jq openssl ca-certificates && rm -rf /var/lib/apt/lists/*
ENTRYPOINT []
CMD []
USER 65532:65532
