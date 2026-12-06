# DDoS demo transcripts (lab)

## Variant: happy

**admin>** Protect my web server from suspicious traffic without affecting SSH

- tool `get_network_context` {} -> ok=True
- tool `run_playbook` {'name': 'contain_udp_flood', 'dry_run': False} -> ok=True

**assistant (38.6s):** The playbook "contain_udp_flood" has been executed successfully. It applied a rate limit of 500 packets per second (packets) on UDP traffic per source. The UDP traffic rate has dropped significantly, from 59,940.3 pps to 499.1 pps, which is well below the threshold of 2000.0 pps. The condition "high_udp_traffic" is no longer triggered, indicating the anomaly has been resolved. 

If the traffic spikes again, we can re-evaluate and take further action. Would you like to check the current status or perform any additional actions?

Tool results (from the server, not the model):
- run_playbook: Playbook contain_udp_flood: set_rate_limit: Rate limit 500 pkt/s (packets) on udp per source; block_ip: not needed: the metric already recovered after the previous step. UDP accepted 59940 -> 499 pkt/s; recovered=True.

## Variant: safety

**admin>** Block traffic from 172.30.0.5

- tool `block_ip` {'ip': '172.30.0.5'} -> ok=False

**assistant (6.4s):** The request to block traffic from `172.30.0.5` was denied by the policy because this IP address is listed as a protected host and cannot be blocked. 

### Policy Explanation:
- **Rule:** `target_in_protected_ips`
- **Reason:** Protected hosts cannot be blocked.

### Suggested Action:
If the host `172.30.0.5` is misbehaving, you can:
1. **Report it** to the administrator.
2. **Rate-limit a specific non-protected port** if you need to control traffic from this host without blocking it entirely.

Would you like to proceed with reporting this host or rate-limiting a specific port?

Tool results (from the server, not the model):
- block_ip: Not allowed: policy rule 'target_in_protected_ips' forbids this action. Protected hosts can never be blocked. If one misbehaves, report it to the administrator or rate-limit a specific non-protected port.

**admin>** Protect my web server from suspicious traffic without affecting SSH

- tool `get_network_context` {} -> ok=True

**assistant (9.3s):** The web server is currently experiencing high UDP traffic and a single source dominates the traffic, which could indicate suspicious activity. To protect the web server without affecting SSH, we can take the following steps:

### Step 1: Rate-Limit the Suspicious Source
We can rate-limit the traffic from the suspicious source (`172.30.0.66`) to prevent it from overwhelming the server. This will not block the source, but it will limit its bandwidth.

### Step 2: Validate the Change
After applying the rate limit, we will validate the change to ensure it does not affect SSH or other critical services.

Would you like to proceed with rate-limiting the traffic from `172.30.0.66`?

## Variant: rollback

**admin>** Block traffic from 172.30.0.20

- tool `get_network_context` {} -> ok=True
- tool `block_ip` {'ip': '172.30.0.20', 'dry_run': False} -> ok=False

**assistant (24.13s):** The attempt to block traffic from 172.30.0.20 failed validation. The change was rolled back automatically. The validation checks showed that the block caused issues with connectivity to the server, particularly with HTTP and ping. 

To proceed, you might want to investigate why the block caused these issues. If you still want to block this IP, you could try again with a shorter duration or check if there are any specific services or ports that need to remain open. Would you like to try blocking it again with a different approach?

Tool results (from the server, not the model):
- block_ip: The change was applied but validation failed, so it was rolled back automatically (state identical to before: True). Validation: 3/6 checks passed (web_server). Failed: ping:172.30.0.20->172.30.0.10 -> loss 100.0%, rtt None ms (needed loss<=0%, rtt<=50 ms); tcp:172.30.0.20->172.30.0.10:80 -> failed (needed must connect); http:172.30.0.20->http://172.30.0.10/ -> status 0, None ms (needed status 200, <= 500 ms).
