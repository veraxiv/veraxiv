# Loopback development proxy listens on unprivileged 5173/8443 only.
# Upstream CAP_NET_BIND_SERVICE file capability cannot execute with cap_drop ALL.
FROM caddy:2.11.4-alpine@sha256:5f5c8640aae01df9654968d946d8f1a56c497f1dd5c5cda4cf95ab7c14d58648
RUN setcap -r /usr/bin/caddy
