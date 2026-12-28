# PostgreSQL image with fixed peer identities for local Rust service sockets.
# Keep the upstream image digest pinned; service UIDs are part of the peer-auth contract.
FROM postgres:17.6-alpine3.22@sha256:ef257d85f76e48da1c64832459b59fcaba1a4dac97bf5d7450c77753542eee94

RUN addgroup -S -g 21000 veraxiv-services \
    && addgroup postgres veraxiv-services \
    && adduser -S -D -H -u 21001 -G veraxiv-services -s /sbin/nologin veraxiv-identity \
    && adduser -S -D -H -u 21002 -G veraxiv-services -s /sbin/nologin veraxiv-delegation \
    && adduser -S -D -H -u 21003 -G veraxiv-services -s /sbin/nologin veraxiv-gateway \
    && adduser -S -D -H -u 21004 -G veraxiv-services -s /sbin/nologin veraxiv-runner \
    && adduser -S -D -H -u 21005 -G veraxiv-services -s /sbin/nologin veraxiv-receipt \
    && adduser -S -D -H -u 21006 -G veraxiv-services -s /sbin/nologin veraxiv-log \
    && adduser -S -D -H -u 21014 -G veraxiv-services -s /sbin/nologin veraxiv-recovery \
    && adduser -S -D -H -u 21040 -G veraxiv-services -s /sbin/nologin veraxiv-secret-custodian \
    && adduser -S -D -H -u 21059 -G veraxiv-services -s /sbin/nologin veraxiv-slack-delivery \
    && adduser -S -D -H -u 21061 -G veraxiv-services -s /sbin/nologin veraxiv-slack-installation \
    && adduser -S -D -H -u 21062 -G veraxiv-services -s /sbin/nologin veraxiv-teams-delivery \
    && adduser -S -D -H -u 21064 -G veraxiv-services -s /sbin/nologin veraxiv-teams-installation \
    && adduser -S -D -H -u 21067 -G veraxiv-services -s /sbin/nologin veraxiv-gh-review-installer \
    && adduser -S -D -H -u 21065 -G veraxiv-services -s /sbin/nologin veraxiv-gh-review-delivery

COPY deploy/local/postgres/pg_hba.conf /etc/postgresql/pg_hba.conf
COPY deploy/local/postgres/pg_ident.conf /etc/postgresql/pg_ident.conf

# Upstream initialization uses /var/run/postgresql explicitly. That socket
# remains inside this container; only the restricted service socket is shared.
CMD ["postgres", "-c", "hba_file=/etc/postgresql/pg_hba.conf", "-c", "ident_file=/etc/postgresql/pg_ident.conf", "-c", "unix_socket_directories=/var/run/postgresql,/run/veraxiv-postgres", "-c", "unix_socket_group=veraxiv-services", "-c", "unix_socket_permissions=0770"]
