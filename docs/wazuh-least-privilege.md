# Least-privilege Wazuh accounts for SOCmation

**These steps change the Wazuh deployment. Run them only after the operator approves.** SOCmation never runs
them itself.

## Indexer: read-only account

SOCmation sends only `POST wazuh-alerts-*/_search`, `GET wazuh-alerts-*/_mapping/field/...`,
`GET /_plugins/_security/authinfo` (allowed for every authenticated user) and optionally `GET /`. The built-in
`read` action group covers search and field-mapping reads. Run on the Wazuh host, where the Indexer listens on
loopback. `curl -u admin` prompts for the admin password; no `-k`, the root CA is given explicitly.

```bash
CA=/etc/wazuh-indexer/certs/root-ca.pem
URL=https://127.0.0.1:9200
# 1. role: read wazuh-alerts-* only
curl --cacert $CA -u admin -X PUT "$URL/_plugins/_security/api/roles/socmation_read" \
  -H 'Content-Type: application/json' \
  -d '{"index_permissions":[{"index_patterns":["wazuh-alerts-*"],"allowed_actions":["read"]}]}'
# 2. user: choose a long password without " or \ ; it is sent on stdin, not on the command line
read -rsp 'New socmation_reader password: ' P; echo
printf '{"password":"%s","backend_roles":[]}' "$P" | curl --cacert $CA -u admin -X PUT \
  "$URL/_plugins/_security/api/internalusers/socmation_reader" -H 'Content-Type: application/json' --data-binary @-
unset P
# 3. map the role to the user
curl --cacert $CA -u admin -X PUT "$URL/_plugins/_security/api/rolesmapping/socmation_read" \
  -H 'Content-Type: application/json' -d '{"users":["socmation_reader"]}'
```

Optional: add `"cluster_permissions":["cluster:monitor/main"]` to the role so the connection test can show the
cluster version; without it that step reports `skip`.

### Verify (reads only; nothing is written)

```bash
curl --cacert $CA -u socmation_reader "$URL/_plugins/_security/authinfo"          # roles: only socmation_read
curl --cacert $CA -u socmation_reader "$URL/wazuh-alerts-*/_search?size=0"        # 200
curl --cacert $CA -u socmation_reader "$URL/.opendistro_security/_search?size=0"  # 403
curl --cacert $CA -u admin "$URL/_plugins/_security/api/roles/socmation_read"     # allowed_actions: ["read"]
```

Write permission is checked from the role definition above instead of by attempting a write, so a
misconfigured account cannot add a document to a Wazuh index during verification.

**Caution.** Wazuh's password tool and some upgrade procedures re-apply
`/etc/wazuh-indexer/opensearch-security/internal_users.yml` with `securityadmin`, which can remove users created
only through the REST API. After any such operation, run the verify step again.

## Server API: read-only account (optional)

Create `socmation_api` in the Dashboard (Server management > Security) and map it to the built-in
`agents_readonly` role; check the role name in your version before mapping. SOCmation calls only
`POST /security/user/authenticate` (token) and `GET /agents`.

## Rotation

Change the password in Wazuh, update `SOCMATION_WAZUH_INDEXER_PASSWORD` (`deploy/.env` for Docker), restart the
worker.
