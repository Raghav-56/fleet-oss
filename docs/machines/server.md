# server

What runs here, on which ports, its quirks, and how to recover it.

| Service | Port | Reachable from |
|---|---|---|
| sshd | 22 | public, keys only |

## Recovery

1. `ssh server` (Tailscale SSH)
2. `ssh server-public` (key)
3. The provider's web console
