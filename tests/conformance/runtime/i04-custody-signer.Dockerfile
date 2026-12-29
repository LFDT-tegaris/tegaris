FROM ubuntu@sha256:33ceb71981b602c1a7443a53469e4dba065f7503eab3078a2d7a57a2ab987517

COPY node /usr/local/bin/node
COPY libcrypto.so.3 /usr/local/lib/libcrypto.so.3
COPY runtime-libs /opt/openpc-runtime-libs
COPY toolroot/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so /opt/openpc-pkcs11/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
COPY i04-softhsm2.conf /etc/softhsm/softhsm2.conf
COPY i04-local-overlay-support.mjs /opt/openpc/runtime/i04-local-overlay-support.mjs
COPY i04-pkcs11-custody-service.mjs /opt/openpc/runtime/i04-pkcs11-custody-service.mjs
COPY i04-pkcs11-purpose-signer.node /opt/openpc/runtime/i04-pkcs11-purpose-signer.node
COPY local-assertion.json /opt/openpc/config/local-assertion.json

ENV LD_LIBRARY_PATH=/usr/local/lib:/opt/openpc-pkcs11/usr/lib/x86_64-linux-gnu:/opt/openpc-runtime-libs
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/node", "/opt/openpc/runtime/i04-pkcs11-custody-service.mjs"]
