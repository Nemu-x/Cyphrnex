# A directory for tests: OpenLDAP with the attributes of Active Directory that matter here.
# Its certificates are created with the image, so no key is part of the repository.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache openldap openldap-back-mdb openssl \
    && mkdir -p /certs /data && cd /certs \
    && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=Synthetic CA" -keyout ca.key -out ca.crt \
    && openssl req -newkey rsa:2048 -nodes -subj "/CN=directory" -keyout server.key -out server.csr \
    && printf "subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n" > extensions \
    && openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 3650 -extfile extensions -out server.crt
COPY slapd.conf base.ldif /etc/openldap/
RUN slapadd -f /etc/openldap/slapd.conf -l /etc/openldap/base.ldif
EXPOSE 389 636
CMD ["slapd", "-d", "none", "-f", "/etc/openldap/slapd.conf", "-h", "ldap:/// ldaps:///"]
