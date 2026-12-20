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
- Record the pivot with the `pivot_add` tool (and read it back with
  `pivot_list` / `pivot_get`), not only in a fact or free-form note.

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

    ssh -D 127.0.0.1:1080 -N -f user@FOOTHOLD          # SOCKS5 listener on THIS worker, exits through FOOTHOLD
    ssh -L 127.0.0.1:18080:INTERNAL_HOST:80 -N -f user@FOOTHOLD  # local forward; listener is on THIS worker
    ssh -R 9000:localhost:9000 user@FOOTHOLD             # reverse
    ssh -o ExitOnForwardFailure=yes -N -L 127.0.0.1:18080:INTERNAL_HOST:80 user@FOOTHOLD

`ssh -D` and `ssh -L` bind on the machine where `ssh` runs (the worker), not on
the foothold. If SSH itself must traverse an existing proxy, add an explicit
ProxyCommand (for example `-o ProxyCommand='nc -X 5 -x 127.0.0.1:1080 %h %p'`);
do not assume that `ssh` existing means a direct route exists.

### 3. Proxychains and proxy-aware probes

`proxychains4` works by preloading a library. The worker's `nmap` is a static
wrapper that ignores `LD_PRELOAD` and reads only `ALL_PROXY`; therefore
`proxychains4 nmap ...` does **not** send nmap through the SOCKS pivot. Use a
local SSH forward and connect to the forwarded local port directly:

    ssh -o ExitOnForwardFailure=yes -N -f -L 127.0.0.1:18080:INTERNAL_HOST:80 user@FOOTHOLD
    curl --noproxy '*' --max-time 10 -sv http://127.0.0.1:18080/ -o /dev/null

Or, for a proxy-aware probe, keep the proxy environment explicit and clear the
ambient proxy variables so a global HTTP proxy cannot steal the request:

    PCONF="$PWD/.artex-proxychains.conf"
    printf 'strict_chain\nproxy_dns\n[ProxyList]\nsocks5 127.0.0.1 1080\n' > "$PCONF"
    test -r "$PCONF" && test -w "$PCONF"
    env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy \
      proxychains4 -f "$PCONF" -q curl --noproxy '*' --max-time 10 -sv http://INTERNAL_HOST/ -o /dev/null

For nmap through an SSH dynamic forward, the wrapper's supported path is its
`ALL_PROXY` environment, not proxychains:

    ALL_PROXY=socks5h://127.0.0.1:1080 nmap -sT -Pn -p 22,80,443 INTERNAL_HOST

### 4. Verify and record

A response from the target network is the proof. Capture the exact command and
the response bytes/status before recording:

    curl --noproxy '*' --max-time 10 -sv http://127.0.0.1:18080/ -o /dev/null
    ALL_PROXY=socks5h://127.0.0.1:1080 nmap -sT -Pn -p 22,80,443 INTERNAL_HOST

If either command fails, the result is **inconclusive**: report the command,
exit status, and error text. Do not call a tool failure a closed port, and do
not call it proof that the network is unreachable.

Once a real response exists, call the campaign tool:

    pivot_add(from_host="FOOTHOLD", to_cidr="10.0.0.0/24", method="socks", proxy="socks5://127.0.0.1:1080", evidence_node_id=<fact-id>)
    pivot_list()
    pivot_get(pivot_id=<id>)

The command-line names above are tool-call sketches; use the actual `pivot_add`,
`pivot_list`, and `pivot_get` schemas exposed by the agent. `pivot_add` does not
echo the proxy URL; `pivot_get` reads it when a later tool needs it.

## Evidence

The interface/route output that shows the network, the tunnel command, and a
response from a host that was unreachable before. A tunnel with no verified
response is not a pivot.

## Stop conditions

- No second interface and no route: there is nothing to pivot to.
- Tunnel dies repeatedly: check the SSH session and host keys; do not loop.
- The new network is out of scope: stop and record the boundary.
- The only result is a timeout, connection error, or tool failure: label it
  **inconclusive**, not closed/unreachable.
