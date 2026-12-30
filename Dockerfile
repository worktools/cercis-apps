# Runtime image bundling `cercis-server`, `unionid v0.16.0`, and the Respo+Calcit web console.
# Built by `.github/workflows/docker.yml` from precompiled release artifacts.
FROM ubuntu:24.04

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata curl \
    && rm -rf /var/lib/apt/lists/*

COPY docker-stage/cercis-server /usr/local/bin/cercis-server
COPY docker-stage/unionid /usr/local/bin/unionid
COPY docker-stage/web-dist /opt/cercis/web/dist

RUN chmod +x /usr/local/bin/cercis-server /usr/local/bin/unionid \
    && mkdir -p /data/cercis

EXPOSE 7900
ENTRYPOINT ["/usr/local/bin/cercis-server"]
