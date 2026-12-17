# Fleet

Fleet records who and what may reach each of your machines, with which **Credential**, and how. It is the record you configure the **Enforcement points** from.

## Language

### Who

**Identity**:
Anything that can be granted access: a **Person**, an **Agent**, or a **Device**.
_Avoid_: user (clashes with OS account), principal

**Person**:
A human **Identity**: you, or someone you share a **Host** with.
_Avoid_: user, member

**Agent**:
A non-human **Identity** that acts on its own schedule, such as a backup job, a coding agent, a GitHub Actions workflow or a tunnel service. Each **Agent** runs on one **Host**, or in one named place outside the fleet, such as a GitHub-hosted runner.
_Avoid_: bot, service account

**Device**:
A machine as seen by the tailnet, either owned by a **Person** or carrying a tag.
_Avoid_: node, peer

### Where

**Host**:
A machine that accepts connections and is listed in the inventory. Every **Host** is also a **Device** unless it is off the tailnet.
_Avoid_: server, box, machine (in writing)

**Account**:
An OS login on a **Host** (ubuntu, alice) that a **Grant** lands in.
_Avoid_: user

**Shared device**:
A **Device** on the tailnet that belongs to another **Person**'s Tailscale account. It is listed but not managed.

### How

**Credential**:
A secret that proves an **Identity**: an SSH private key, a tailnet node key, or an API token. Each one has a single **Holder**.
_Avoid_: key (too narrow), secret (too broad)

**Holder**:
Where a **Credential**'s private half lives: a **Host**, or a named place outside the fleet such as another **Person**'s device or a CI secret.

**Grant**:
A rule that an **Identity** may reach an **Account** on a **Host** through a **Route**, optionally limited by source, command or expiry.
_Avoid_: permission, ACL entry, access

**Route**:
The path a **Grant** uses: Tailscale SSH, key-based SSH over the tailnet, key-based SSH over the public internet, or a provider console.
_Avoid_: method, channel

**Enforcement point**:
The system that actually allows or refuses a connection, such as the tailnet policy, a **Host**'s sshd with its authorized keys, or GitHub's key list. Fleet audits these and never replaces them.

**Break-glass route**:
A **Route** kept for when everything else fails, such as the provider's console or an offline key. It is not used day to day.

**Drift**:
A difference between what Fleet declares and what an **Enforcement point** actually holds.
