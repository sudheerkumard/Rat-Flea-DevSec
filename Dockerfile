# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
# RAT Flea DevSec Platform API + console — hardened multi-stage image, with the deep-scanning toolchain
# (Opengrep + RAT Flea rule pack, Trivy, Checkov, Bandit) so repository scans run every engine.
#
#   docker build -t ghcr.io/sudheerkumard/rat-flea-devsec:2.0.0 .
#   docker run ... ghcr.io/sudheerkumard/rat-flea-devsec:2.0.0            # API (default)
#   docker run ... ghcr.io/sudheerkumard/rat-flea-devsec:2.0.0 migrate    # apply database migrations, then exit
#   docker run ... ghcr.io/sudheerkumard/rat-flea-devsec:2.0.0 admin tenants
#
# Release builds pin the base image by digest (ARG PY_BASE=python:3.12-slim@sha256:...) and are signed with cosign.
ARG PY_BASE=python:3.12-slim
# Deep-scanning toolchain (all open source, see THIRD-PARTY-NOTICES.md). Pinned; Opengrep binaries checked by SHA-256.
# Trivy (Apache-2.0) built from their release tags with a current Go toolchain and patched
# golang.org/x modules: the upstream release binaries carry a Go standard library and x/net that the image scan rejects.
FROM golang:1.27-alpine AS gotools
ARG TRIVY_VERSION=0.77.0
ARG TARGETARCH
# Build Trivy from source (default, supply-chain hardened) or download the official prebuilt binary (fast).
# Source build needs Go module downloads; on a throttled or HTTPS-inspected network set GOPROXY to a reachable mirror,
# e.g. --build-arg GOPROXY=https://goproxy.io,direct . TRIVY_FROM_SOURCE=0 skips the compile entirely and fetches the
# release tarball (minutes, not hours) — optionally pin TRIVY_SHA256 to verify it.
ARG TRIVY_FROM_SOURCE=1
ARG GOPROXY=https://proxy.golang.org,direct
ARG TRIVY_SHA256=
COPY config/certs/ /tmp/extra-ca/
# Pre-staged binaries for restricted / air-gapped networks (see vendor/README.md): the build uses them instead of
# reaching the internet when present. Downloads below retry before failing.
COPY vendor/ /tmp/vendor/
RUN for cert in /tmp/extra-ca/*.crt; do \
      [ -f "$cert" ] || continue; \
      printf '\n' >> /etc/ssl/certs/ca-certificates.crt; \
      cat "$cert" >> /etc/ssl/certs/ca-certificates.crt; \
    done
# build-only stage (nothing from apk reaches the final image)
# hadolint ignore=DL3018
RUN apk add --no-cache git ca-certificates curl tar \
 && if ls /tmp/extra-ca/*.crt >/dev/null 2>&1; then cp /tmp/extra-ca/*.crt /usr/local/share/ca-certificates/ && update-ca-certificates; fi
ENV CGO_ENABLED=0 GOFLAGS=-mod=mod GOPROXY=${GOPROXY}
RUN if [ -f /tmp/vendor/trivy ]; then \
      echo "trivy: using pre-staged binary from vendor/"; cp /tmp/vendor/trivy /usr/bin/trivy; \
    elif [ -f /tmp/vendor/trivy.tar.gz ]; then \
      echo "trivy: using pre-staged tarball from vendor/"; tar -xzf /tmp/vendor/trivy.tar.gz -C /usr/bin trivy; \
    elif [ "$TRIVY_FROM_SOURCE" = "1" ]; then \
      git clone --depth 1 --branch "v${TRIVY_VERSION}" https://github.com/aquasecurity/trivy /src/trivy \
      && cd /src/trivy \
      && go get golang.org/x/net@latest golang.org/x/crypto@latest golang.org/x/text@latest golang.org/x/sys@latest github.com/klauspost/compress@latest \
      && go build -trimpath -ldflags "-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=${TRIVY_VERSION}" -o /usr/bin/trivy ./cmd/trivy; \
    else \
      case "${TARGETARCH:-amd64}" in arm64) a="Linux-ARM64" ;; *) a="Linux-64bit" ;; esac; \
      curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${a}.tar.gz" -o /tmp/trivy.tgz \
      && if [ -n "$TRIVY_SHA256" ]; then echo "${TRIVY_SHA256}  /tmp/trivy.tgz" | sha256sum -c -; else echo "WARNING: prebuilt Trivy binary is not checksum-verified (set TRIVY_SHA256 to pin it)"; fi \
      && tar -xzf /tmp/trivy.tgz -C /usr/bin trivy && rm /tmp/trivy.tgz; \
    fi \
 && /usr/bin/trivy --version
# ---------- scanners stage: Opengrep (LGPL-2.1) and Checkov (Apache-2.0) in their own virtualenv ----------
FROM ${PY_BASE} AS scanners
ARG TARGETARCH
ARG OPENGREP_VERSION=1.33.0
ARG OPENGREP_SHA256_AMD64=2545812755572e1355ea60f96288f82a26eebed7fc8b512430d49d5667214c24
ARG OPENGREP_SHA256_ARM64=d58d332649c347678431647661d83f151aa81a0871648228e16a5767117dff92
ARG CHECKOV_VERSION=3.4.11
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_CERT=/etc/ssl/certs/ca-certificates.crt
COPY config/certs/ /tmp/extra-ca/
COPY vendor/ /tmp/vendor/
RUN if ls /tmp/extra-ca/*.crt >/dev/null 2>&1; then cp /tmp/extra-ca/*.crt /usr/local/share/ca-certificates/ && update-ca-certificates; fi
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN case "${TARGETARCH:-amd64}" in \
      amd64) asset=opengrep_manylinux_x86;     sum="$OPENGREP_SHA256_AMD64" ;; \
      arm64) asset=opengrep_manylinux_aarch64; sum="$OPENGREP_SHA256_ARM64" ;; \
      *) echo "unsupported architecture ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
 && if [ -f /tmp/vendor/opengrep ]; then \
      echo "opengrep: using pre-staged binary from vendor/"; cp /tmp/vendor/opengrep /usr/local/bin/opengrep; \
    else \
      url="https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/${asset}"; \
      ok=; for i in 1 2 3 4 5; do \
        if python -c "import urllib.request,sys;urllib.request.urlretrieve(sys.argv[1], '/usr/local/bin/opengrep')" "$url"; then ok=1; break; fi; \
        echo "opengrep: download attempt $i failed; retrying in $((i*8))s"; sleep $((i*8)); \
      done; \
      [ -n "$ok" ] || { echo "opengrep: all downloads failed. Pre-stage the binary as vendor/opengrep (see vendor/README.md)." >&2; exit 1; }; \
    fi \
 && echo "${sum}  /usr/local/bin/opengrep" | sha256sum -c - \
 && chmod 0555 /usr/local/bin/opengrep
RUN if ls /tmp/vendor/checkov*.whl >/dev/null 2>&1; then \
      echo "checkov: installing from pre-staged wheelhouse in vendor/"; \
      python -m venv /opt/checkov && /opt/checkov/bin/pip install --no-index --find-links /tmp/vendor "checkov==${CHECKOV_VERSION}"; \
    else \
      python -m venv /opt/checkov && /opt/checkov/bin/pip install --retries 5 --timeout 60 "checkov==${CHECKOV_VERSION}"; fi \
 && /opt/checkov/bin/pip uninstall -y pip setuptools wheel \
 && find /opt/checkov -name '__pycache__' -prune -exec rm -rf {} +

# ---------- advisory pack: offline vulnerability data for every component type (see docs/OFFLINE-ADVISORY-PACK.md) ----------
# --build-arg ADVISORY_PACK=0 leaves it out; PLATFORM_PACK=0 keeps only application ecosystems (no OS, NVD, drivers)
FROM ${PY_BASE} AS advisories
ARG ADVISORY_PACK=1
ARG PLATFORM_PACK=1
COPY config/certs/ /tmp/extra-ca/
COPY scripts/build_offline_pack.sh scripts/build_advisory_pack.py scripts/build_os_pack.py scripts/build_cpe_pack.py scripts/build_driver_pack.py scripts/fetch_osv_dumps.py /tmp/pack/
COPY engine/ratflea_engine/ospkg.py /tmp/engine/ratflea_engine/ospkg.py
RUN mkdir -p /out && if [ "$ADVISORY_PACK" = "1" ]; then \
      if ls /tmp/extra-ca/*.crt >/dev/null 2>&1; then cp /tmp/extra-ca/*.crt /usr/local/share/ca-certificates/ && update-ca-certificates; fi; \
      apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
   && WORK=/tmp/work PLATFORM="$PLATFORM_PACK" sh /tmp/pack/build_offline_pack.sh /out \
   && rm -rf /tmp/work /var/lib/apt/lists/*; fi

# ---------- licence database: declared licences of the most-used packages (see docs/OFFLINE-ADVISORY-PACK.md) ----------
# The engine ships the database (engine/ratflea_engine/data/licences.json.gz, refreshed weekly), so builds need no network
# for it. --build-arg LICENCE_REFRESH=1 downloads a fresher copy into the advisory pack instead (5 to 20 minutes).
FROM ${PY_BASE} AS licences
ARG LICENCE_REFRESH=0
ARG LICENCE_TOP=5000
COPY config/certs/ /tmp/extra-ca/
COPY scripts/build_licence_pack.py /tmp/pack/
COPY engine/ratflea_engine/license_policy.py engine/ratflea_engine/licence_db.py /tmp/engine/ratflea_engine/
RUN mkdir -p /out && if [ "$LICENCE_REFRESH" = "1" ]; then \
      if ls /tmp/extra-ca/*.crt >/dev/null 2>&1; then cp /tmp/extra-ca/*.crt /usr/local/share/ca-certificates/ && update-ca-certificates; fi; \
      LICENCE_TOP="$LICENCE_TOP" python /tmp/pack/build_licence_pack.py /out || echo "offline licence database skipped"; fi

# ---------- build stage: compilers and pip live here only ----------
FROM ${PY_BASE} AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_CERT=/etc/ssl/certs/ca-certificates.crt
# Networks that inspect HTTPS: trust the company root certificates placed in config/certs (see its README)
COPY config/certs/ /tmp/extra-ca/
RUN if ls /tmp/extra-ca/*.crt >/dev/null 2>&1; then cp /tmp/extra-ca/*.crt /usr/local/share/ca-certificates/ && update-ca-certificates; fi
RUN python -m venv /venv
# Hash-locked dependencies: every package is installed at an exact version and verified against its published hash.
# Regenerate with: uv pip compile backend/requirements.txt --python-version 3.12 --generate-hashes --universal -o backend/requirements.lock
ARG EXTRA_REQUIREMENTS=""
COPY backend/requirements.lock /tmp/requirements.lock
COPY backend/requirements-cloud.lock /tmp/requirements-cloud.lock
RUN if [ -n "$EXTRA_REQUIREMENTS" ]; then /venv/bin/pip install --retries 5 --timeout 60 --require-hashes -r /tmp/requirements-cloud.lock; \
    else /venv/bin/pip install --retries 5 --timeout 60 --require-hashes -r /tmp/requirements.lock; fi \
 && /venv/bin/pip uninstall -y pip setuptools wheel \
 && find /venv -name '__pycache__' -prune -exec rm -rf {} +

# ---------- runtime stage: no package manager, no shell tools beyond the base, non-root ----------
FROM ${PY_BASE} AS runtime
LABEL org.opencontainers.image.title="RAT Flea DevSec" \
      org.opencontainers.image.vendor="Sudheer Kumar (RAT Flea DevSec)" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.source="https://github.com/sudheerkumard/Rat-Flea-DevSec"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH=/venv/bin:$PATH \
    RATFLEA_MODE=enterprise RATFLEA_CACHE_DIR=/var/lib/ratflea/cache \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
# git: fetch repositories hosted on AWS CodeCommit, Google Cloud and self-hosted Git servers (run hardened, see scm.py)
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends git ca-certificates squashfs-tools && rm -rf /var/lib/apt/lists/* \
 && pip uninstall -y pip setuptools wheel 2>/dev/null; \
    groupadd -g 10001 ratflea && useradd -u 10001 -g 10001 -M -s /usr/sbin/nologin ratflea
COPY --from=build /usr/local/share/ca-certificates/ /usr/local/share/ca-certificates/
RUN update-ca-certificates >/dev/null
COPY --from=build /venv /venv
COPY --from=gotools /usr/bin/trivy /usr/local/bin/trivy
COPY --from=scanners /usr/local/bin/opengrep /usr/local/bin/opengrep
COPY --from=scanners /opt/checkov /opt/checkov
RUN ln -s /opt/checkov/bin/checkov /usr/local/bin/checkov \
 && trivy --version >/dev/null && checkov --version >/dev/null
WORKDIR /opt/ratflea
COPY --chown=root:root engine engine
COPY --chown=root:root backend backend
COPY --chown=root:root console console
COPY --chown=root:root policies policies
COPY --chown=root:root config config
COPY --chown=root:root --from=advisories /out advisories
COPY --chown=root:root --from=licences /out/ advisories/
COPY --chown=root:root LICENSE THIRD-PARTY-NOTICES.md /usr/share/doc/rat-flea-devsec/
COPY --chown=root:root docs/legal /usr/share/doc/rat-flea-devsec/legal
COPY --chown=root:root scripts/build_enterprise_console.py scripts/build_enterprise_console.py
RUN python scripts/build_enterprise_console.py && rm -rf scripts
COPY --chown=root:root --chmod=0555 deploy/docker/entrypoint.sh /usr/local/bin/ratflea
RUN sed -i 's/\r$//' /usr/local/bin/ratflea   # tolerate Windows (CRLF) checkouts
RUN rm -rf backend/tests && chmod -R a-w /opt/ratflea
RUN mkdir -p /var/lib/ratflea/evidence /var/lib/ratflea/cache && chown 10001:10001 /var/lib/ratflea/evidence /var/lib/ratflea/cache   # writable volumes for the non-root user (evidence; scanner cache and vulnerability databases)
USER 10001:10001
EXPOSE 8080
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s \
  CMD python -c "import urllib.request,sys;sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz',timeout=2).status==200 else 1)"
WORKDIR /opt/ratflea/backend
ENTRYPOINT ["/usr/local/bin/ratflea"]
CMD ["api"]
