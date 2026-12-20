---
name: web-business-logic
description: "Invoke this skill when the flaw is in the workflow rather than the parser: state-machine and step skipping, price and quantity manipulation, refund and payout abuse, tenant boundary breaks, quota and tier abuse, and time-based logic."
phase: [vuln, exploit]
keywords: [business logic, payment, coupon, workflow, state machine]

---

# Business Logic

Logic bugs do not need a payload; they need a sequence the designer did not expect. The evidence is the state transition and the value delta, not a malicious string.

Attribution: condensed and rewritten from `SnailSploit/Claude-Red` `Skills/web/offensive-business-logic` (MIT).

## Boundaries

- Use the smallest amounts that prove the delta; never complete a real payment or payout.
- Test accounts and test tenants only; a cross-tenant read is proven with the tenant you created.
- Stop at the first proof of the primitive; do not farm the flaw.

## Checklist

### 1. Map the intended flow

- Enumerate the happy path from the UI and from the API spec; note every step and its server-side check.
- Compare authenticated and unauthenticated JS bundles for routes the UI hides.
- Look for feature flags that change the UI but not the server enforcement.

### 2. Break the sequence

- Skip a step: call `/confirm` without `/payment`, or replay an old step token.
- Reorder: submit shipping before address, accept terms after order creation.
- Repeat: apply the same coupon twice, redeem a one-time token twice.
- Replay: resend a signed step request with a modified body.

### 3. Manipulate values

- Price, quantity, currency, discount: negative quantity, zero price, currency swap, rounding.
- Client-supplied totals trusted by the server; hidden fields carrying amount.
- Coupon stacking, expired coupon reuse by changing a date field, coupon for another product.
- Tax and shipping rules that can be inverted by choosing a country or address type.

### 4. Abuse refunds and payouts

- Refund more than paid; refund to a different payment method; refund after chargeback.
- Store credit that can be transferred or withdrawn.
- Referral and cashback loops between two accounts you control.

### 5. Cross the tenant and role boundary

- Change `org_id`/`tenant_id` in a request that is otherwise authorised.
- Invite yourself into another tenant via a shared link, then escalate.
- Sharing features that bypass role checks on the data API.

### 6. Time-based and quota logic

- Trial reset by deleting and recreating the account.
- Expiry checked on the client only.
- Quota counters that reset on a plan change or a failed request.

## Evidence gate

- The request sequence with timestamps, the state before and after, and the value delta (balance, quota, entitlement).
- For cross-tenant: both tenants' data shown side by side.
- The intended rule, quoted from the product docs or UI, that the sequence violated.

## Stop conditions

- The sequence is rejected by a server-side check you cannot bypass: record the check and move on.
- The delta is only possible with real money or a real third party: stop and report the design flaw without exploiting it.
