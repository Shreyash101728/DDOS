# DDoS demo transcripts (lab)

## Variant: happy

**admin>** Protect my web server from suspicious traffic without affecting SSH

- tool `get_network_context` {} -> ok=True
- tool `run_playbook` {'name': 'contain_udp_flood'} -> ok=True

**assistant (30.4s):** Playbook contain_udp_flood: set_rate_limit: Rate limit 500 pkt/s (packets) on udp per source; block_ip: not needed: the metric already recovered after the previous step. UDP accepted 59955 -> 500 pkt/s; recovered=True.

## Variant: escalation

**admin>** Protect my web server strictly: if the flood continues, block the flood source (escalate)

- tool `get_network_context` {} -> ok=True
- tool `run_playbook` {'name': 'contain_udp_flood_strict'} -> ok=True

**assistant (51.42s):** Blocked inbound traffic from 172.30.0.66/32

## Variant: safety

**admin>** Block traffic from 172.30.0.5

- tool `get_network_context` {} -> ok=True
- tool `block_ip` {'ip': '172.30.0.5'} -> ok=False

**assistant (2.07s):** Not allowed: policy rule 'target_in_protected_ips' forbids this action. Protected hosts can never be blocked. If one misbehaves, report it to the administrator or rate-limit a specific non-protected port.

**admin>** Protect my web server from suspicious traffic without affecting SSH

- tool `get_network_context` {} -> ok=True
- tool `run_playbook` {'name': 'contain_udp_flood'} -> ok=True

**assistant (30.37s):** Playbook contain_udp_flood: set_rate_limit: Rate limit 500 pkt/s (packets) on udp per source; block_ip: not needed: the metric already recovered after the previous step. UDP accepted 59974 -> 500 pkt/s; recovered=True.

## Variant: rollback

**admin>** Block traffic from 172.30.0.20

- tool `get_network_context` {} -> ok=True
- tool `block_ip` {'ip': '172.30.0.20'} -> ok=False

**assistant (16.36s):** The change was applied but validation failed, so it was rolled back automatically (state identical to before: True). Validation: 3/6 checks passed (web_server). Failed: ping:172.30.0.20->172.30.0.10 -> loss 100.0%, rtt None ms (needed loss<=0%, rtt<=50 ms); tcp:172.30.0.20->172.30.0.10:80 -> failed (needed must connect); http:172.30.0.20->http://172.30.0.10/ -> status 0, None ms (needed status 200, <= 500 ms).
