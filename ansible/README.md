# Host rebuild playbooks

Reusable playbooks for the lab hosts. Plain `ansible-core`, no extra collections, no vault. Addresses, tailnet policy, and other site values are not in this tree.

Real values live in a separate private repo (to be created). From this directory, clone it alongside the playbooks as `../homelab-private`:

```
homelab-private/
  inventory.yml     # start from inventory.example.yml
  host_vars/        # start from host_vars.example/
    thor.yml
    slate.yml
  group_vars/       # optional; overrides the role defaults
```

`ansible.cfg` loads `../homelab-private/inventory.yml`. Ansible also reads `host_vars/` and `group_vars/` next to that inventory, and those override the role defaults. Strict SSH host-key checking stays on.

```
ansible-playbook site.yml --check --diff
ansible-playbook site.yml
ansible-playbook site.yml --limit thor
ansible-playbook -i inventory.example.yml --syntax-check site.yml
```

## Roles

| Role | Hosts | What it installs |
|---|---|---|
| common | lab | hostname, timezone, packages, admin user's groups |
| tailscale | lab | apt repo and key, tailscaled, `--ssh`, `--operator`, `--auto-update`, optional Funnel on 443 |
| powerlog | lab | power logger, systemd timer, `/var/lib/powerlog` |
| jetson | thor | fan profile, docker nvidia runtime, nvpmodel mode |
| k3s | thor, slate | k3s binary and a unit file rendered from host vars |
| slate-laptop | slate | lid shut keeps the machine up, unused NVIDIA dGPU powers off, ModemManager ignores a Jetson USB serial console |

`site.yml` runs tailscale before k3s. Bring the server up before the agent.

## Variables

`inventory.example.yml` and `host_vars.example/` show every placeholder. Role defaults are generic (`timezone` UTC, no admin user, no node IP). In the private host vars, set:

| Variable | Where | Purpose |
|---|---|---|
| `admin_user`, `admin_groups`, `host_packages`, `timezone` | either host | account and OS settings |
| `tailnet_suffix` | a host that uses Funnel | MagicDNS suffix, for example `name.ts.net` |
| `tailscale_operator` | optional | local user allowed to run `tailscale` |
| `tailscale_funnel_target` | optional | only set this to publish port 443 |
| `k3s_node_ip`, `k3s_tls_sans` | server | node IP and TLS names, including LAN and tailnet addresses |
| `k3s_server_url`, `k3s_node_ip`, `k3s_flannel_iface` | agent | API URL, node IP, flannel interface |

Secrets are environment variables for that one run. Type them into a concealed prompt, for example `read -rs K3S_TOKEN; export K3S_TOKEN`. Do not put them in a file or in shell history.

| Variable | When |
|---|---|
| `K3S_TOKEN` | first agent run; read the server's `/var/lib/rancher/k3s/server/node-token` |
| `TS_AUTHKEY` | optional one-off Tailscale auth key, if you skip the manual `tailscale up` |

## Bootstrap

On each new host, install Tailscale and run `sudo tailscale up --ssh`, then sign in as the tailnet admin. Ansible reaches the host through Tailscale SSH. No SSH keys or passwords are stored here. If a host key changes, update that host's `known_hosts` file after checking the fingerprint on the machine. Do not turn off host-key checking.
