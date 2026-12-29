# Hardening a self-hosted Wazuh SIEM

I run [Wazuh](https://wazuh.com) 4.14 on a Proxmox VM to monitor my home lab. The stock Docker deployment works out of the box, but it publishes its database and API to the network and ships with demo accounts. This repo documents how I locked it down and how I checked each change.

All addresses, names and emails here are placeholders. No passwords, hashes, keys or certificates are included.

## Result

| Area | Before | After |
|---|---|---|
| Dashboard (443) | Open to the whole LAN, self-signed certificate | Two of my devices, over Tailscale only, trusted certificate |
| Indexer (9200) and API (55000) | Published on every interface | Bound to `127.0.0.1` |
| Indexer accounts | Four unused demo users with public passwords | Removed |
| Agent enrollment (1515) | Any device on the LAN could register | Password required |
| Syslog (514) | Published but unused | Closed |
| SSH | Password logins allowed | Keys only, root login off |
| VM access over Tailscale | Every device on my account, every port | Per-device, per-port rules |
| Monitoring | Firewall and laptop | Also a Windows PC on another network and the SIEM host itself |

I then attacked it myself to check that it catches something: see [Testing it with a simulated attack](#testing-it-with-a-simulated-attack).

Built with help from Claude; I ran, tested and debugged every step.

## Architecture

```mermaid
flowchart LR
    Mac[MacBook] -- "443, 22, 1514-1515" --> TS
    PC["Windows PC, other network"] -- "443, 1514-1515" --> TS
    Phone[Other tailnet devices] -. blocked .-> TS
    TS["Tailscale rules"] --> VM
    LAN[Home LAN] -- "1514-1515, SSH" --> VM
    LAN -. "443 blocked" .-> VM
    subgraph VM["Ubuntu VM on Proxmox"]
        Serve["Tailscale Serve, HTTPS"] --> Dash["Dashboard, 127.0.0.1:443"]
        Dash --> Idx["Indexer, 127.0.0.1:9200"]
        Dash --> Mgr["Manager, 1514-1515"]
        Mgr --> Idx
    end
```

## What I did

### 1. SSH and host firewall
Key-only SSH with root login disabled ([`config/00-hardening.conf`](config/00-hardening.conf)), and `ufw` enabled. I confirmed key login in a second session before turning passwords off.

### 2. Ports that Docker publishes
Docker writes its own iptables rules, so ports it publishes **bypass ufw**. Turning on the firewall did not close 9200, 55000 or 443. I bound them to loopback in the compose file instead ([`config/docker-compose.ports.yml`](config/docker-compose.ports.yml)).

### 3. Least-privilege Tailscale policy
Tailscale grants only add access, so there is no "deny" rule to write. I tagged the VM so it stopped counting as one of my own devices, then replaced the allow-all grant with narrower ones ([`config/tailscale-policy.hujson`](config/tailscale-policy.hujson)).

My router also advertises the home LAN as a subnet route, which gave tailnet devices a second path to the VM through its LAN address. The policy covers both. It also includes tests, so Tailscale rejects an edit that would break the rules those tests cover.

### 4. Dashboard over Tailscale only
A systemd unit adds a `DOCKER-USER` rule that drops dashboard traffic unless it arrives on `tailscale0` ([`config/wazuh-dashboard-lan-block.service`](config/wazuh-dashboard-lan-block.service)). Now that the dashboard is bound to loopback this is a second layer, in case the port binding is ever reverted.

### 5. Trusted certificate
Tailscale Serve terminates HTTPS with a certificate it renews itself, and proxies to the dashboard on loopback:

```
sudo tailscale serve --bg --https=443 https+insecure://127.0.0.1:443
```

`https+insecure` skips verification of Wazuh's self-signed certificate, and that hop never leaves the VM. The trade-off is that the machine's DNS name appears in public certificate transparency logs.

### 6. Demo accounts
I deleted `kibanaro`, `logstash`, `readall` and `snapshotrestore`, and kept `admin` and `kibanaserver`, which Wazuh needs.

### 7. Agents
Agents run on the firewall, my laptop, the Windows PC and the SIEM host. New agents need a password to register, set with `<use_password>yes</use_password>` in the manager config and a password file at `/var/ossec/etc/authd.pass`. I also removed the stock port 514 mapping, since no syslog listener was configured.

### 8. Updates
Ubuntu security updates install automatically. Wazuh is upgraded by hand with a small script ([`config/wazuh-upgrade.sh`](config/wazuh-upgrade.sh)) after a Proxmox snapshot, because an upgrade restarts monitoring and can change the database in ways that can't be undone. The script backs up the compose file, only accepts 4.14 versions, and restores the old file if the download fails. I used it to go from 4.14.9 to 4.14.12.

### 9. Alert tuning
I counted alerts by rule before changing anything. Of about 1,900, none reached level 12, and almost every level 10 alert came from one firewall rule for repeated blocks. My rules ([`config/homelab_rules.xml`](config/homelab_rules.xml)) lower the routine ones and add three of my own: an SSH login from an unexpected address, a critical agent going quiet, and Wazuh starting up. The first two carry MITRE ATT&CK labels.

### 10. Phone alerts
A small integration ([`config/custom-ntfy.py`](config/custom-ntfy.py)) sends level 12 and up to my phone through [ntfy](https://ntfy.sh). The same alert from the same device is sent at most once a day (login alerts can repeat after an hour, so a second attack isn't silent, and the restart notice after five minutes), and messages leave out addresses and usernames because the topic is on a public server. Uptime Kuma checks the agent port from another machine, since a SIEM can't report its own outage.

The manager config needs this block, with a long random topic that stays out of Git:

```xml
<integration>
  <name>custom-ntfy</name>
  <hook_url>https://ntfy.sh/YOUR-RANDOM-TOPIC</hook_url>
  <level>12</level>
  <alert_format>json</alert_format>
</integration>
```

## Testing it with a simulated attack

I acted out a common intrusion against my own VM: guess usernames over SSH, then get in. The "break-in" was my normal key login, so nothing was exposed.

```
for i in $(seq 1 12); do
  ssh -o BatchMode=yes -o PubkeyAuthentication=no intruder$i@<vm>
done
sleep 15
ssh <my-user>@<vm> 'echo LOGGED IN'
```

![Wazuh events from the test, newest first](images/attack-test-alerts.png)

| Stage | Wazuh rule | Level | MITRE ATT&CK |
|---|---|---|---|
| Guessing usernames | 5710, login with a non-existent user | 5 | T1110.001 Password Guessing |
| Enough guesses to be an attack | 5712, brute force | 10 | T1110 Brute Force |
| A login that works, from the same address | 40112, multiple failures followed by a success | 12 | T1078 Valid Accounts, T1110 |

**Reading it.** The guesses alone are common noise, and with password logins off they can't succeed. The success 16 seconds later from the same address is what matters, because it could mean someone found a way in. That is why only the last alert reaches my phone:

<img src="images/attack-test-phone.png" alt="Phone notification: Login succeeded after repeated failures" width="420">

The phone screenshot is from a second run, after I gave rule 40112 a clearer message.

**If it were real**, I would:
1. Check the source address and which account and key were used.
2. Cut that device's access in Tailscale and end its SSH session.
3. Remove the key from `authorized_keys`, and replace it.
4. Look at what the session did: `sudo` use, new users, keys, cron jobs and file changes.
5. Restore from a clean snapshot if anything had been changed.

## How I verified it

| Check | Result |
|---|---|
| Dashboard from the two allowed devices | Loads |
| Phone on the tailnet to the dashboard (Tailscale policy test) | Denied |
| Dashboard at the VM's LAN address | Times out |
| Demo logins against the indexer | `401` for all four |
| `docker compose ps` | 9200 and 55000 on `127.0.0.1` |
| Registering an agent without the password | `ERROR: Invalid password. Unable to add agent` |
| Simulated SSH login from an unknown address | Critical alert on my phone |
| Simulated brute force followed by a login | Detected at each stage, critical alert on my phone |
| After a reboot | Containers, HTTPS proxy, firewall rule and agent all start on their own |

```
for u in kibanaro logstash readall snapshotrestore; do
  curl -sk -o /dev/null -w "$u %{http_code}\n" -u $u:$u https://127.0.0.1:9200
done
```

## What I learned

- **`403` and `401` mean different things.** After I removed the demo users from `internal_users.yml`, one still returned `403`: the password was accepted and only the page was refused. That file only seeds the database on first start, so the live accounts had to be deleted separately.
- **Reinstalling an agent keeps its old settings.** The Windows agent was installed and running but never appeared, because an older `ossec.conf` pointed at a server that no longer existed. The agent log showed it straight away.
- **Check that a control is on, not just configured.** I saved a blank enrollment password by mistake. The config said `yes`, but the enrollment service had quietly shut down. Only its log and a test registration showed the real state.
- **Test alerts all the way to the phone.** After I changed the ntfy topic, Wazuh kept detecting correctly but nothing reached me, and nothing reported an error. Only the attack test exposed it.
- **A running service is not a reporting one.** I now confirm new agents in the dashboard, not just on the endpoint.

## Known limits

- The dashboard has one admin login and no second factor. Reaching it at all requires one of two approved devices.
- Agent ports 1514 and 1515 are still reachable from the whole home LAN, because the agents need them.
- Everything runs on a single node, so there is no failover.

## Still to do

- Review the alert counts again after a week with all agents connected
