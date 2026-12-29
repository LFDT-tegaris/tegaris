FROM ubuntu@sha256:33ceb71981b602c1a7443a53469e4dba065f7503eab3078a2d7a57a2ab987517

COPY node /usr/local/bin/node
COPY libcrypto.so.3 /usr/local/lib/libcrypto.so.3
COPY runtime-libs /opt/openpc-runtime-libs
COPY toolroot /opt/openpc-pkcs11
COPY expect-packages /tmp/openpc-expect-packages
RUN dpkg --unpack /tmp/openpc-expect-packages/*.deb \
    && dpkg --configure tzdata \
    && dpkg --configure -a \
    && rm -rf /tmp/openpc-expect-packages
COPY i04-pkcs11-expect.tcl /opt/openpc/runtime/i04-pkcs11-expect.tcl
COPY i04-pkcs11-provisioner /opt/openpc/runtime/i04-pkcs11-provisioner
COPY i04-softhsm2.conf /etc/softhsm/softhsm2.conf
COPY i04-local-overlay-support.mjs /opt/openpc/runtime/i04-local-overlay-support.mjs
COPY i04-pkcs11-provisioner.mjs /opt/openpc/runtime/i04-pkcs11-provisioner.mjs

ENV LD_LIBRARY_PATH=/usr/local/lib:/opt/openpc-pkcs11/usr/lib/x86_64-linux-gnu:/opt/openpc-runtime-libs
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/node", "/opt/openpc/runtime/i04-pkcs11-provisioner.mjs"]
