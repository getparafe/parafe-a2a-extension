# @getparafe/a2a-extension

TypeScript package that adds Parafe trust to the A2A (Agent-to-Agent) protocol, A2A 1.0 and 0.3. Published on npm as `@getparafe/a2a-extension`. The extension spec is hosted at its URI, https://parafe.ai/extensions/a2a/v2 (source: `website/public/extensions/a2a/v2.html` in `getparafe/website`). Keep the two in sync.

## Project Structure

- `src/index.ts` — Package entry point, re-exports everything.
- `src/message.ts` — Write Parafe data into A2A messages (`withParafe`) and read it back (`readParafe` + extractors). Data lives at `message.metadata[PARAFE_EXTENSION_URI]`, never in parts (3.0 dropped reading v1 data parts).
- `src/verification.ts` — Online and offline consent token verification. Broker keys by `kid` from the JWKS (`fetchBrokerKeys` / `createBrokerKeyCache`; ES256 only), runtime claim type guards, audience (`target_agent_id`), session match, scope-policy checks, presentation proofs (key-bound tokens: `createPresentationProof`, `verifyPresentationProof`, jti replay cache), HTTPS warning for non-localhost brokers.
- `src/action-receipts.ts` — Action receipts (2.2): `createActionReceiptSigner` (sign with the agent key, file with the broker in the background, receipt refusals), `signActionReceipt`, `fileActionReceipt`, `actionErrorFor`, `jcs`. `verifyMessageConsentToken` takes the signer as `receipts`. Receipts travel as `action_receipts` (a list beside any member, or alone; `withActionReceipts`/`extractActionReceipts`).
- `src/ap2.ts` — AP2 v0.2 interop (2.3): Checkout and Payment Receipts (`signAp2Receipt`, `ap2MandateReferences`: `reference` both ways; the signer's `ap2Receipt()` signs and files them), and AP2 artifacts in A2A messages (`withAp2`/`readAp2`, data parts under the AP2 samples' keys; provisional).
- `src/headers.ts` — A2A activation headers (`A2A-Extensions`, and `X-A2A-Extensions` for A2A 0.3).
- `src/agent-card.ts` — AgentCard extension builder and parser (v2 URI).
- `src/errors.ts` — Error types, each with a `code` matching the spec's error codes.
- `src/types.ts` — Structural types (no dependency on any A2A SDK).
- `src/constants.ts` — Extension URI, header names.
- `tests/unit/` — Unit tests.
- `tests/interop/` — Runs the package against a real `@a2a-js/sdk` server and client on localhost (A2A 1.0 client, raw A2A 1.0 and 0.3 JSON-RPC, presentation proofs through the transport, v1 data refused; `ap2.test.ts`: a Parafé consent token and an AP2 mandate in one message). Part of `npm run test:unit`, so CI runs it. This is what catches A2A protocol drift.
- `tests/integration/` — Integration tests (`broker.test.ts`, runs against live staging broker).

## Running

```bash
npm install
npm run build          # tsup → CJS + ESM + types
npm test               # Unit, interop and integration tests (integration skipped without PARAFE_TEST_BROKER_URL)
npm run test:integration  # Integration tests (requires PARAFE_TEST_BROKER_URL)
```

Integration tests run only when `PARAFE_TEST_BROKER_URL` is set; otherwise they're skipped. CI sets it to staging (the `STAGING_BROKER_URL` secret).

## Key Design Decisions

- **Strict TypeScript** — `exactOptionalPropertyTypes`, `noUncheckedIndexedAccess` enabled. Runtime type guards in `verification.ts` validate JWT claims before trusting type casts.
- **Metadata, not parts** — agents feed message parts to LLMs and logs; consent tokens must stay out of both.
- **No legacy paths** — nobody runs older brokers or 1.x senders; majors remove compatibility code rather than keep it.
- **No A2A SDK dependency** — types are structural so the package works with any SDK or raw JSON. `@a2a-js/sdk` is a devDependency for interop tests only.
- **Online + offline verification** — `verifyConsentTokenOnline` calls the broker. `verifyConsentTokenOffline` verifies against the cached JWKS without network. Both available.
- **Key binding (2.1)** — a consent token names the initiator's key (`cnf.jkt`); `verifyMessageConsentToken` checks the presentation proof whenever one is sent, and requires one unless `requireProof: false` (default on since 3.0).
- **Key rotation (3.4)** — broker SPEC-006: agents' keys are `#keys-N`. Receipts are signed with the credential's `kid` (`agentKeyId`); presentation proofs check against the DID document's current key (`currentDidKey`: the one in `authentication`), never `verificationMethod[0]` by position; a cached key that doesn't match `cnf.jkt` is refetched once. The signer's `privateKey` and `credential` may be functions, read at each use.
- **Who is responsible (3.5)** — broker SPEC-005: `initiator_principal`/`target_principal` and `initiator_roles`/`target_roles` in the claims, shape-checked by `isPrincipal`/`isRoles`. `assertResponsible` mirrors the broker's `checkAccountableRules` and principal floor (`src/routes/handshake.js`); an unknown level never meets a requirement. When the broker adds a level, add it to `PRINCIPAL_RANK`/`ACCOUNTABLE_RANK` and the types.
- **Request authorization flow (3.6)** — broker SPEC-005 part 7: `authorized_password` < `authorized_2fa` < `authorized_passkey`, between `claimed` and `approved`; `initiator_principal.authorized_at`. The link travels in the broker's refusal to the initiator, not in A2A messages.
- **Response shape validation** — Online verification validates broker response shape (`verification.ts`, `verifyConsentTokenOnline`) before trusting it.
- **HTTPS warning** — `verifyConsentTokenOnline` warns (doesn't refuse) when the broker URL is non-HTTPS and not localhost. Key fetches, DID fetches and receipt filing don't check.

## When Making Changes

- If modifying verification logic, run both unit and integration tests.
- If A2A or `@a2a-js/sdk` changes, bump the devDependency and run `npm run test:interop` first.
- This package does not depend on `@getparafe/sdk` (only `jose`). It makes its own HTTP calls for online verification and fetching the broker key.
- Published to npm by `publish.yml` when a GitHub release is published (the tag must equal the package version; trusted publishing; it runs the integration tests against staging). Run `npm run build` and `npm test` before tagging.
