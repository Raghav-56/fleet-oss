# When SSH over Tailscale fails

Check in this order. Each step rules out one cause.

1. **Tunnel.** `tailscale ping <host>`. A pong proves the two devices can reach each other. It says nothing about access rules, so SSH can still be blocked.
2. **Tailscale policy.** Check that a rule allows your device to reach port 22 on the target. Tailscale SSH also needs an `ssh` rule naming the login. A tagged device loses its owner's identity, so rules written for you no longer cover it.
3. **Firewall on the target.** On Windows, the rule's profile must match the network category of the Tailscale interface.
4. **SSH server.** Run `ssh localhost` on the target.
5. **Login.** `ssh -v <host>` shows which keys are offered. `ssh -G <host>` shows the config SSH really uses.

`fleet status` covers the device state and the SSH port for every host at once.
