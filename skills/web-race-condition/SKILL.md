---
name: web-race-condition
description: "Invoke this skill when a state change can be raced: single-packet attack and limit overrun on coupons, balances, quotas, votes and one-time tokens, TOCTOU on file and permission checks, and reproducing a race with the smallest request count."
phase: [vuln, exploit]
keywords: [race condition, toctou, concurrency, double spend]

---

# Race Conditions and TOCTOU

A race is a window between check and use. On the web the window is usually a database read followed by a write, and the cheapest way to hit it is to make the requests arrive in one TCP segment.

Attribution: condensed and rewritten from `SnailSploit/Claude-Red` `Skills/web/offensive-race-condition` (MIT).

## Boundaries

- Concurrency stays in the tens, never hundreds; the goal is a window, not load.
- Never race a payment capture, refund, or irreversible state change against real money. Use the test account and the smallest denomination.
- Stop as soon as the duplicated effect is proven; do not repeat it to "make sure".

## Checklist

### 1. Find the windows

- One-time actions: coupon redemption, gift-card top-up, vote, invitation accept, password reset token use, email verification.
- Balance and quota: withdraw, transfer, credit, API quota consumption, seat allocation.
- Uniqueness: register the same username/email twice, create two resources with one idempotency key.
- Permission checks: approve and revoke at the same time, accept an invite then change role.

### 2. Choose the technique

- Single-packet attack: HTTP/2, all requests' final frames in one TCP segment (Burp "send group in parallel", or a custom script). Works when the server is fast.
- Last-byte sync: HTTP/1.1, send all but the last byte of each request, then the final bytes together.
- Limit overrun: fire N requests at the same instant and check how many succeeded beyond the limit.
- Classic thread race: only when the window is wide (slow external call inside the handler).

### 3. Measure the baseline

- One request: expected single effect.
- Sequential N requests: the limit should hold.
- Concurrent N requests: count successes, compare to the sequential baseline.
- Platform primitive: `race_probe` fires the same request N times at once through the recording proxy, reports status/body patterns and varying JSON fields, and counts `success_contains` beyond `max_success`; use its output as the burst record, then read the post-state separately.

### 4. Prove the duplicated effect

- Coupon: balance increases by more than the coupon value.
- Withdraw: balance goes negative or two payouts reference the same balance read.
- Registration: two accounts with the same identifier.
- Record the response set and the resulting state read afterwards.

### 5. TOCTOU variants

- Upload a file, then replace it before the scanner reads it.
- Symlink swap in a path the app writes to.
- Permission change between check and use on a shared resource.
- Cache invalidation race: stale permission cached after a revoke.

## Reference

| Primitive | Use |
|---|---|
| Single-packet attack | HTTP/2, tightest window |
| Last-byte sync | HTTP/1.1 keep-alive |
| Limit overrun | quota, coupon, votes |
| Parallel group | Burp Repeater send-group |
| Sequential control | baseline comparison |

## Evidence gate

- Request set (count, timing), the responses, and the post-state read that shows the duplicated effect.
- The baseline sequential run that shows the limit holds.
- State the window: which read and which write were raced.

## Stop conditions

- No duplicated effect after the single-packet attempt and one limit-overrun round: record the endpoint as serialized and stop.
- Effect appears only under load that degrades the service: out of bounds, stop.
