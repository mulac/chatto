# Agent platform — PyPI-only registry proxy

`apps/registry-proxy/` is the answer to Calum's review on PR #70: the
old 443 rule permitted public IPv4 HTTPS generally, while the intended
grant is package installation only. Agent pods and sandbox jobs now
reach the public internet only through this proxy, and only for PyPI.

## What is here

- `registry-proxy.yaml` (Flux-managed): the `registry-proxy`
  namespace, the `pypi-proxy` Deployment (nginxinc/nginx-unprivileged
  1.29-alpine, multi-arch digest pin, nginx user, read-only root
  filesystem), the ClusterIP Service :8080, and the namespace policy
  (ingress only from `agents` and `agent-sandbox`; egress only DNS and
  public 443).
- `nginx.conf` (Flux-managed via ConfigMap): the server. Two locations
  only — `/simple/` proxied to `https://pypi.org/simple/` and
  `/packages/` proxied to `https://files.pythonhosted.org/packages/`,
  GET/HEAD only, everything else 404. The simple-API answers are
  rewritten so wheel links point back at this proxy. This config is
  the allowlist: NetworkPolicy cannot name hosts, so the broad 443
  egress rule lives on this one purpose-built pod only, and the nginx
  config is what makes it PyPI-only.

## Upstream TLS is verified

The proxy checks the upstream certificate on every request
(`proxy_ssl_verify on`, `proxy_ssl_server_name on`, `proxy_ssl_name` set
to `pypi.org` / `files.pythonhosted.org` per location,
`proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt`,
chain depth 3). nginx's default is to not verify, which PR #70's
re-review flagged. The CA bundle is the one in the digest-pinned
`nginx-unprivileged` image; checked that the file exists in that image
and that both hosts verify against it. If the image pin changes, re-check
the path: nginx refuses to start when the file is missing.

## How clients use it

`PIP_INDEX_URL` + `PIP_TRUSTED_HOST` in the agent pod template
(`apps/agents/agent-pod-template.yaml`) and the job template
(`apps/agent-sandbox/job-template.yaml`) point pip at
`http://pypi-proxy.registry-proxy.svc.cluster.local:8080/simple/`.
Plain HTTP inside the cluster; the proxy does TLS to PyPI itself.
Container image pulls are unaffected (the kubelet pulls those).

## Known limits (not hidden)

- PyPI only. npm, apt and anything else is not proxied: if a job or
  agent needs a package that is not on PyPI, it belongs in a prebuilt
  allowlisted image instead — jobs have no other network. Adding
  another registry is adding another location block here, by PR.
- The proxy's network egress is still a broad 443 except-list, because
  NetworkPolicy cannot name hosts. If nginx.conf ever proxied a third
  host, the network would allow it; the config is the control, so
  review it as one.
