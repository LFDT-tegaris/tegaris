FROM ubuntu@sha256:33ceb71981b602c1a7443a53469e4dba065f7503eab3078a2d7a57a2ab987517

COPY node /usr/local/bin/node
COPY i04-local-overlay-support.mjs /opt/openpc/runtime/i04-local-overlay-support.mjs
COPY i04-pkcs11-boundary.mjs /opt/openpc/runtime/i04-pkcs11-boundary.mjs

USER 20001:20001
ENTRYPOINT ["/usr/local/bin/node", "/opt/openpc/runtime/i04-pkcs11-boundary.mjs"]
