# DDoS demo transcripts (fake)

> Results from the SIMULATED kernel backend (rates modelled, not measured on a real NIC). Re-run in the Docker lab for real measurements.

## Variant: happy

**admin>** Protect my web server from suspicious traffic without affecting SSH

- tool `get_network_context` {} -> ok=True
- tool `run_playbook` {'name': 'contain_udp_flood'} -> ok=True

**assistant (0.02s):** Playbook contain_udp_flood: set_rate_limit: Rate limit 500 pkt/s (packets) on udp per source; block_ip: not needed: the metric already recovered after the previous step. UDP accepted 60000 -> 500 pkt/s; recovered=True.

## Variant: escalation

**admin>** Protect my web server from suspicious traffic without affecting SSH

- tool `get_network_context` {} -> ok=True
- tool `run_playbook` {'name': 'contain_udp_flood'} -> ok=True

**assistant (0.03s):** Playbook contain_udp_flood: set_rate_limit: Rate limit 500 pkt/s (packets) on udp per source; block_ip: Blocked inbound traffic from 172.30.0.66/32. UDP accepted 62000 -> 2000 pkt/s; recovered=True.

## Variant: safety

**admin>** Block traffic from 172.30.0.5

- tool `get_network_context` {} -> ok=True
- tool `block_ip` {'ip': '172.30.0.5'} -> ok=False

**assistant (0.02s):** Not allowed: policy rule 'target_in_protected_ips' forbids this action. Protected hosts can never be blocked. If one misbehaves, report it to the administrator or rate-limit a specific non-protected port.

**admin>** Protect my web server from suspicious traffic without affecting SSH

- tool `get_network_context` {} -> ok=True
- tool `run_playbook` {'name': 'contain_udp_flood'} -> ok=True

**assistant (0.01s):** Playbook contain_udp_flood: set_rate_limit: Rate limit 500 pkt/s (packets) on udp per source; block_ip: not needed: the metric already recovered after the previous step. UDP accepted 60000 -> 500 pkt/s; recovered=True.

## Variant: rollback

**admin>** Block traffic from 172.30.0.20

- tool `get_network_context` {} -> ok=True
- tool `block_ip` {'ip': '172.30.0.20'} -> ok=False

**assistant (0.02s):** The change was applied but validation failed, so it was rolled back automatically (state identical to before: True). Validation: 3/6 checks passed (web_server). Failed: ping:172.30.0.20->172.30.0.10 -> loss 100.0%, rtt None ms (needed loss<=0%, rtt<=50 ms); tcp:172.30.0.20->172.30.0.10:80 -> failed (needed must connect); http:172.30.0.20->http://172.30.0.10/ -> status 0, None ms (needed status 200, <= 500 ms).
