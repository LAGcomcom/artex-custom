---
name: web-graphql
description: "Invoke this skill when the target exposes a GraphQL endpoint: endpoint discovery, introspection and schema reconstruction when disabled, field-level authorization gaps, batching and alias abuse, resolver injection, and subscription hijacking."
phase: [vuln, exploit]
keywords: [graphql, introspection, batching, resolver]

---

# GraphQL Testing

GraphQL changes the authorization question: the same object is reachable through many fields, and the server may check the query root but not each resolver. Field-level testing is where the bugs are.

Attribution: condensed and rewritten from `SnailSploit/Claude-Red` `Skills/web/offensive-graphql` (MIT).

## Boundaries

- Batching and alias abuse stay at small counts; a 10k-alias query is a DoS.
- Introspection-disabled servers: reconstruct from errors and field suggestions, do not brute-force wildly.
- Do not use subscription hijacking against real users' sessions.

## Checklist

### 1. Find and fingerprint the endpoint

- Common paths: `/graphql`, `/api/graphql`, `/v1/graphql`, `/query`, `/gql`.
- `GET` with `?query={__typename}`, `POST` with JSON, and `application/graphql` content type.
- Error style reveals the implementation: Apollo, graphql-java, Graphene, Hasura, AWS AppSync.

### 2. Get the schema

- Full introspection: `{__schema{types{name fields{name args{name type{name}}}}}}`.
- If disabled: field suggestions in error messages, `__type(name:"User"){fields{name}}`, and the client bundle's queries.
- Hasura: `__schema` plus `/v1/metadata` when exposed.
- Note every mutation and every object field that returns another object.

### 3. Field-level authorization

- Query a field the UI never requests: `user(id:VICTIM){email phone role}`.
- Nested traversal: `order(id:X){customer{email}}` where the order check exists but the customer check does not.
- Node interface: `node(id:"...")` with a fragment on `User` — the global ID often bypasses per-type checks.
- Mutations that accept an owner or tenant argument.

### 4. Abuse the query shape

- Aliases: many copies of a mutation in one request (`a:redeem` `b:redeem`), bypassing rate limits and racing.
- Batching: an array of operations in one HTTP request; check whether auth is applied per operation.
- Depth and complexity: nested recursion to exhaust the resolver, only within the engagement's budget.

### 5. Injection into resolvers

- Arguments passed to SQL or NoSQL: string-breaking payloads inside `filter` arguments.
- `__typename` and interface confusion to reach types the schema hides.
- File upload via multipart GraphQL, and SSRF through URL arguments.

### 6. Subscriptions

- WebSocket endpoint auth: many servers authenticate the handshake but not each subscription.
- Subscribe to another user's topic by guessing the channel or object id.
- Check whether the connection token is validated after expiry.

## Reference

| Goal | Query |
|---|---|
| Fingerprint | `{__typename}` |
| Schema | `{__schema{types{name}}}` |
| Type probe | `{__type(name:"User"){fields{name}}}` |
| Node access | `{node(id:"ID"){... on User{email}}}` |
| Alias abuse | `{a:op b:op c:op}` |

## Evidence gate

- The exact query, the response with the unauthorized field, and the schema fragment that shows the field exists.
- For batching: the single request and the multiple effects it produced.
- State the resolver that lacked the check.

## Stop conditions

- Introspection is off and suggestions are disabled, and the client bundle yields no queries: record the endpoint and stop.
- Every field enforces the same authorization as its parent: record the model as consistent.
