---
name: pivot-tunnel
description: "Invoke this skill when a foothold must reach a network the task cannot route to: SSH local/remote/dynamic forwarding, proxychains, SOCKS through an existing session, and multi-hop chains. Records the pivot so later tools can use it."
phase: [post]
kinds: [host]
technologies: [ssh, socks, tcp]
keywords: [pivot, tunnel, port forward, ssh -L, ssh -R, ssh -D, proxychains, socks5, chisel, ligolo, multi-hop]
requires_commands: [ssh, sshpass, proxychains4]
requires_paths: [/workspace]
success_check: "a tool reaches a host in the new network through the pivot and its response is captured"
---

# Pivoting and tunneling

A pivot is only useful if the next tool can actually use it. Build the tunnel,
verify it with one command against one host, then record the proxy URL in the
attack state so the planner and later workers reuse it instead of rebuilding it.

## Boundaries

- One tunnel per path; do not chain five forwards when one SOCKS proxy covers
  the subnet.
- The pivot host is a production system: no port scanners across the whole new
  network from it. Targeted reachability checks only.
- Close tunnels you are not using; a forgotten SOCKS proxy is an open door.
- Record the pivot in task_pivots with its proxy URL (sealed), not only in a fact.

## Checklist

### 1. Confirm the new network exists

    ip a; ip route
    cat /etc/hosts
    arp -a

From the foothold, list the interfaces and routes. A second NIC or a route to
10.0.0.0/8 is the pivot signal.

### 2. SSH forwarding

The worker root filesystem is read-only and `/etc/proxychains4.conf` does not
exist for uid 10001. Keep every config in the task workspace instead:

    ssh -D 1080 -N -f user@FOOTHOLD              # SOCKS5 listener on the foothold
    ssh -L 8080:INTERNAL_HOST:80 user@FOOTHOLD    # local forward
    ssh -R 9000:localhost:9000 user@FOOTHOLD      # reverse

If SSH itself must traverse an existing proxy, add an explicit ProxyCommand
(for example `-o ProxyCommand='nc -X 5 -x 127.0.0.1:1080 %h %p'`); do not assume
that `ssh` existing means a direct route exists.

### 3. Proxychains (workspace config, never /etc)

    PCONF="$PWD/.artex-proxychains.conf"
    printf 'strict_chain\nproxy_dns\n[ProxyList]\nsocks5 127.0.0.1 1080\n' > "$PCONF"
    test -r "$PCONF" && test -w "$PCONF"
    proxychains4 -f "$PCONF" -q curl http://INTERNAL_HOST/

### 4. Verify and record

    proxychains4 -f "$PCONF" -q nmap -sT -Pn -p 22,80,443 INTERNAL_HOST

The response through the proxy is the proof. Write task_pivot:
from_host=FOOTHOLD, to_cidr=10.0.0.0/24, proto=socks5, proxy=socks5://127.0.0.1:1080.

## Evidence

The interface/route output that shows the network, the tunnel command, and a
response from a host that was unreachable before. A tunnel with no verified
response is not a pivot.

## Stop conditions

- No second interface and no route: there is nothing to pivot to.
- Tunnel dies repeatedly: check the SSH session and host keys; do not loop.
- The new network is out of scope: stop and record the boundary.
