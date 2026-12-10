FROM registry.suse.com/bci/bci-micro:15.7@sha256:6e09e0016f7beab3c2ebdc15bdf91bcd8eeaff0090a2049be9e99c62ce71219a AS final
ARG LONG_ARCH="x86_64"
ARG SHORT_ARCH="amd64"
ARG EBPF_SUBFOLDER="x86_64"
RUN : # No-op command to create an explicit layer - this fixes a weird buildkit/buildx bug on macos arm

# Temporary build stage image
FROM registry.suse.com/bci/bci-base:15.7@sha256:ae5e41724bc6ebc30d641e509a06f62807aa7799259debad7c4f06cd7b1008c6 AS chroot-builder
# Install system packages using builder image that has zypper
COPY --from=final / /chroot/

ARG LONG_ARCH="x86_64"
ARG SHORT_ARCH="amd64"
ARG EBPF_SUBFOLDER="x86_64"

# Re-use the same env vars the original Dockerfile exported
ENV DOCKER_STS_AGENT=true \
    DOCKER_DD_AGENT=true \
    PATH=/opt/stackstate-agent/bin/agent/:/opt/stackstate-agent/embedded/bin/:$PATH \
    CURL_CA_BUNDLE=/opt/stackstate-agent/embedded/ssl/certs/cacert.pem \
    LONG_ARCH=${LONG_ARCH} \
    SHORT_ARCH=${SHORT_ARCH} \
    EBPF_SUBFOLDER=${EBPF_SUBFOLDER}

RUN zypper -n --gpg-auto-import-keys --installroot /chroot refresh && \
    zypper -n --gpg-auto-import-keys --installroot /chroot update && \
    zypper -n --installroot /chroot install util-linux libudev1 ca-certificates curl wget xz iproute2 conntrack-tools \
      'libacl1>=2.4.0-150000.4.6.1' 'libattr1>=2.6.0-150000.4.3.1' \
      'libpcre2-8-0>=10.42-150600.3.3.1' 'glibc>=2.38-150600.14.61.1' \
      'libexpat1>=2.10.0-150700.3.21.1' \
      'libopenssl3>=3.5.0-150700.5.53.2' 'openssl-3>=3.5.0-150700.5.53.2' \
      'glib2-tools>=2.78.6-150600.4.41.1' 'libgio-2_0-0>=2.78.6-150600.4.41.1' \
      'libglib-2_0-0>=2.78.6-150600.4.41.1' 'libgmodule-2_0-0>=2.78.6-150600.4.41.1' \
      'libgobject-2_0-0>=2.78.6-150600.4.41.1' && \
    zypper -n --root /chroot clean --all

RUN mkdir -p /chroot/opt/stackstate-agent/bin/agent \
    && mkdir -p /chroot/etc/stackstate-agent \
    && mkdir -p /chroot/var/log/stackstate-agent

COPY ebpf-object-files/${EBPF_SUBFOLDER} /chroot/opt/stackstate-agent/ebpf
COPY DockerFiles/agent/stackstate*.yaml   /chroot/etc/stackstate-agent/
COPY process-agent                        /chroot/opt/stackstate-agent/bin/agent/
COPY DockerFiles/agent/probe.sh           /chroot/
COPY DockerFiles/agent/entrypoint/init-process.sh /chroot/

RUN chmod 755 /chroot/probe.sh /chroot/init-process.sh /chroot/opt/stackstate-agent/bin/agent/process-agent && \
    chroot /chroot useradd -r -s /sbin/nologin -g root stackstate-agent && \
    chroot /chroot chown -R stackstate-agent:root /etc/stackstate-agent /var/log/stackstate-agent && \
    rm -rf /chroot/var/cache/zypp /chroot/tmp/* /chroot/var/tmp/*

FROM final

ARG EBPF_SUBFOLDER="x86_64"

ENV DOCKER_STS_AGENT=true \
    DOCKER_DD_AGENT=true \
    PATH=/opt/stackstate-agent/bin/agent/:/opt/stackstate-agent/embedded/bin/:$PATH \
    CURL_CA_BUNDLE=/opt/stackstate-agent/embedded/ssl/certs/cacert.pem \
    STS_SYSTEM_PROBE_BPF_DIR=/opt/stackstate-agent/ebpf \
    DD_SYSTEM_PROBE_BPF_DIR=/opt/stackstate-agent/ebpf

# Copy *only* the prepared /chroot filesystem from the builder image
COPY --from=chroot-builder /chroot/ /

# The user, permissions, etc. were already created inside /chroot
# so there is nothing more to do here.

# Volumes that must stay read/write for kubernetes “readOnlyRootFS” setups
VOLUME ["/etc/stackstate-agent", "/var/log/stackstate", "/tmp"]

WORKDIR /opt/stackstate-agent/bin/agent

HEALTHCHECK --interval=2m --timeout=5s --retries=2 \
  CMD ["/probe.sh"]

CMD ["/init-process.sh"]
