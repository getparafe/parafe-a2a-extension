# @getparafe/a2a-extension

Parafé trust for the [A2A protocol](https://a2a-protocol.org). Adds cryptographic agent identity, brokered mutual authentication, and scoped consent to agent-to-agent calls, for A2A 1.0 (and 0.3).

```
npm install @getparafe/a2a-extension
```

**Specification:** [`https://parafe.ai/extensions/a2a/v2`](https://parafe.ai/extensions/a2a/v2). The URI of the extension is also where its spec lives.

| | |
|---|---|
| Extension URI | `https://parafe.ai/extensions/a2a/v2` |
| A2A versions | 1.0 and 0.3 |
| Works with | [`@a2a-js/sdk`](https://www.npmjs.com/package/@a2a-js/sdk) 1.x, any other A2A SDK, or raw A2A JSON |
| Runtime | Node 18+, browsers, edge runtimes (only depends on `jose`) |

---

## How it works

1. The **agent** (the one being called) declares its Parafé requirements, per scope, in its agent card.
2. The **client** (the calling agent) starts a handshake with the Parafé broker and sends the broker's challenge in an A2A message.
3. The agent completes the handshake with the broker and returns a broker-signed **consent token**.
4. The client includes the token in every following message. The agent verifies it before acting: offline, with the broker's public keys (JWKS).

All Parafé data rides in the message's **metadata**, under the extension URI, and never in message `parts`. Agents usually hand `parts` to a language model and store them in chat logs. A consent token belongs in neither.

```json
{
  "messageId": "6f1c…",
  "role": "ROLE_USER",
  "parts": [{ "text": "Two dozen glazed for pickup at 9." }],
  "extensions": ["https://parafe.ai/extensions/a2a/v2"],
  "metadata": {
    "https://parafe.ai/extensions/a2a/v2": {
      "consent": { "token": "eyJhbGciOiJFUzI1NiIsImtpZCI6…", "session_id": "sess_7d2…" }
    }
  }
}
```

The handshake uses the same slot: `handshake_challenge` (client → agent), then `handshake_complete` (agent → client). An agent that refuses sends `error`. Since 2.2 the agent signs an **action receipt** for each action it performs or refuses and returns it in `action_receipts`, beside any other Parafé data in the reply; both sides can file it with the broker, and the session receipt lists every one. See the [spec](https://parafe.ai/extensions/a2a/v2) for every field.

You need a Parafé account ([platform.parafe.ai](https://platform.parafe.ai)) and a registered agent. The [Parafé SDK](https://github.com/getparafe/sdk) (`@getparafe/sdk`) talks to the broker. This package handles the A2A side.

---

## Agent side (the agent being called)

### 1. Declare Parafé in your agent card

```typescript
import { buildAgentCardExtension, type ScopeRequirement } from '@getparafe/a2a-extension';

export const SCOPES: Record<string, ScopeRequirement> = {
  'check-menu': { permissions: ['read_menu'], minimum_authorization_modality: 'autonomous' },
  'order-donuts': { permissions: ['read_menu', 'create_order'], minimum_authorization_modality: 'attested' },
};
// Modalities, weakest to strongest: autonomous < attested < delegated < verified.
// 'delegated' and 'verified' mean the broker checked a user-signed AP2 mandate
// (claims.mandate_refs lists it); set ap2_trusted_issuers in the broker scope policy.

const card = {
  name: 'SoHo Donuts Shop Agent',
  // … supportedInterfaces, skills, etc.
  capabilities: {
    extensions: [
      buildAgentCardExtension({ agentId: 'prf_agent_donuts01', scopeRequirements: SCOPES, required: false }),
    ],
  },
};
```

**Say what the broker enforces, from the broker.** Build `scope_requirements` from your agent's scope policies so the card matches them when you build it (rebuild it when a policy changes): who the initiator must be (`minimum_identity_assurance`, `minimum_verification_tier`), who must be responsible for it (see [below](#who-is-responsible-for-the-other-agent)), `exclusions`, reputation floors, and the AP2 issuers you trust (by key thumbprint):

```typescript
import { scopeRequirementsFromPolicies } from '@getparafe/a2a-extension';

const { scope_policies } = await (await fetch(`https://api.parafe.ai/agents/${agentId}/scope-policies`)).json();
const scopeRequirements = await scopeRequirementsFromPolicies(scope_policies);
```

**`required` is a real choice:**

- `required: true`: the agent serves nobody without Parafé. A2A 1.0 servers, including `@a2a-js/sdk`, reject any request that doesn't activate the extension (error `-32008`) before your code runs. That's enforcement for free.
- `required: false`: the agent also serves callers without Parafé, for example to answer questions about the menu. You must then check consent yourself before every action inside a Parafé scope.

### 2. Answer handshakes and verify consent (`@a2a-js/sdk` executor)

```typescript
import { ParafeClient } from '@getparafe/sdk';
import {
  PARAFE_EXTENSION_URI,
  createBrokerKeyCache,
  readParafe,
  verifyMessageConsentToken,
  withParafe,
  withActionReceipts,
  parafeErrorData,
  createActionReceiptSigner,
} from '@getparafe/a2a-extension';

const BROKER_URL = 'https://api.parafe.ai'; // or staging / http://localhost:3000; the same one as in your agent card
const parafe = new ParafeClient({ brokerUrl: BROKER_URL, apiKey: process.env.PARAFE_API_KEY });
const brokerKeys = createBrokerKeyCache(BROKER_URL); // the broker's JWKS; refetches if the broker adds a key
// 2.2: sign an action receipt for what this agent does or refuses; filed with the broker in the background
const receipts = createActionReceiptSigner({
  agentId: 'prf_agent_donuts01',
  privateKey,
  brokerUrl: BROKER_URL, // default: production
  credential: () => parafe.exportKeys().credential, // read at each filing, so a renewed credential is used
});

class ShopExecutor implements AgentExecutor {
  async execute(ctx: RequestContext, bus: ExecutionEventBus) {
    let reply: Message = { messageId: randomUUID(), contextId: ctx.contextId, role: Role.ROLE_AGENT, parts: [], /* … */ };
    try {
      const data = readParafe(ctx.userMessage);

      if (data && 'handshake_challenge' in data) {
        const c = data.handshake_challenge;
        const { sessionId, consentToken } = await parafe.completeHandshake({ handshakeId: c.handshake_id, challengeNonce: c.challenge });
        reply = withParafe(reply, {
          handshake_complete: { handshake_id: c.handshake_id, status: 'authenticated', session_id: sessionId, consent_token: consentToken.token },
        });
      } else {
        // Before any action inside a Parafé scope:
        const { claims, sessionId, completeAction } = await verifyMessageConsentToken(ctx.userMessage, brokerKeys, {
          agentId: 'prf_agent_donuts01', // reject tokens issued for any other agent
          action: 'create_order',
          scopeRequirements: SCOPES, // defence in depth: scope, permissions and modality match your card
          receipts, // a refusal is receipted automatically (the error carries it)
        });
        // … place the order; claims.authorization_modality says what human backing it has,
        // claims.initiator_roles and claims.initiator_principal who is responsible for the other agent
        const { receipt } = await completeAction({ businessRef: order.id }); // or { result: 'error', error: 'failed' }
        reply = withActionReceipts(reply, [receipt]); // one receipt per action; several per turn is fine
      }
      ctx.context.addActivatedExtension(PARAFE_EXTENSION_URI); // echoes A2A-Extensions in the response
    } catch (err) {
      reply = withParafe(reply, parafeErrorData(err)); // why (e.g. SCOPE_VIOLATION), with the signed refusal receipt
    }
    bus.publish(AgentEvent.message(reply));
    bus.finished();
  }
}
```

Not using `@a2a-js/sdk`? The same functions take plain A2A JSON messages, and `isParafeActivated(req.headers)` tells you whether the request activated the extension.

**Use one broker URL everywhere.** Keys from `createBrokerKeyCache(url)` or `fetchBrokerKeys(url)` remember their broker (`brokerUrl`), and `verifyMessageConsentToken` fetches initiators' DID documents from it unless you pass `brokerUrl`. The receipt signer doesn't see your keys: pass it `brokerUrl` too (it defaults to production, and `verifyMessageConsentToken` warns once when the signer files with another broker than the keys came from). Use the same URL in `buildAgentCardExtension({ brokerUrl })`.

**Action receipts (2.2).** With `receipts`, a failed consent check signs an error receipt (`excluded`, `not_permitted`, `consent_expired`, `proof_invalid` or `consent_invalid`), files it and attaches it to the thrown error; `parafeErrorData(err)` returns it to the client in `action_receipts`, beside the `error`. On success, `completeAction()` signs and files the receipt for the outcome. Filing runs in the background: call `receipts.flush()` before you close the session; a failed filing goes to `onFileError` (default `console.warn`, naming the broker), and its `filed` resolves to `null`. Renewing the agent's credential revokes the old one, so pass `credential` as a function that returns the current one (read at each filing), not a string, if the agent renews while running. The broker learns action names, results and your `businessRef`, never the message content (`details` and `request` are sent only as hashes). Without a consent token in the message there's nothing to bind a receipt to, so none is signed. **If a language model decides which tools to call,** tell it to attempt the tool and let the consent check refuse: a model that declines a forbidden request on its own never reaches the check, so the refusal isn't receipted.

---

## Client side (the calling agent)

```typescript
import { ClientFactory, ServiceParameters, withA2AExtensions } from '@a2a-js/sdk/client';
import { ParafeClient } from '@getparafe/sdk';
import {
  PARAFE_EXTENSION_URI,
  parseAgentCardExtension,
  withParafe,
  withConsentToken,
  withSessionClosed,
  extractHandshakeComplete,
  extractActionReceipts,
} from '@getparafe/a2a-extension';

// 1. Discover: fetch the card (at /.well-known/agent-card.json) and read the Parafé requirements
const card = await (await fetch('https://shop.example/.well-known/agent-card.json', { headers: { 'A2A-Version': '1.0' } })).json();
const requirements = parseAgentCardExtension(card.capabilities?.extensions);
// requirements.params.agent_id, .broker_url, .scope_requirements['order-donuts']

const a2a = await new ClientFactory().createFromAgentCard(card);
const activate = { serviceParameters: ServiceParameters.create(withA2AExtensions(PARAFE_EXTENSION_URI)) };

// 2. Handshake: get a challenge from the broker and send it to the agent
const { handshakeId, challengeForTarget } = await parafe.handshake({
  targetAgentId: requirements.params.agent_id,
  scope: 'order-donuts',
  permissions: ['read_menu', 'create_order'],
  authorization: ParafeClient.authorization.attested({ instruction: 'get me donuts', platform: 'whatsapp' }),
});
const reply = await a2a.sendMessage({
  message: withParafe(newMessage('Hi, I\'d like to order.'), {
    handshake_challenge: {
      handshake_id: handshakeId,
      challenge: challengeForTarget,
      initiator_agent_id: parafe.credentialStatus().agentId,
      broker_url: requirements.params.broker_url,
      requested_scope: 'order-donuts',
    },
  }),
}, activate);
const { session_id, consent_token } = extractHandshakeComplete(reply);

// 3. Every following message carries the token, and a proof that you hold the key it's bound to
const message = newMessage('Two dozen glazed for 9am.');
const proof = await parafe.createPresentationProof(consent_token, message.messageId); // or createPresentationProof(token, privateKey)
const agentReply = await a2a.sendMessage({ message: withConsentToken(message, consent_token, session_id, proof) }, activate);

// The agent's reply carries its signed action receipt; file your copy too, so it's indexed even if the agent doesn't
for (const r of extractActionReceipts(agentReply)) await parafe.fileActionReceipt(session_id, r);

// 4. When you close the session, tell the agent and hand it the receipt
const receipt = await parafe.closeSession(session_id);
await a2a.sendMessage({ message: withSessionClosed(newMessage('Thanks!'), session_id, receipt.receipt) }, activate);
```

The SDK picks the right activation header for the A2A version it negotiated. Sending raw HTTP? Use `activationHeaders()`: `A2A-Version: 1.0` + `A2A-Extensions` for A2A 1.0, or `X-A2A-Extensions` for A2A 0.3.

---

## AP2 receipts (merchant side)

If your agent is a merchant and a shopping agent presents an [AP2](https://github.com/google-agentic-commerce/AP2) v0.2 Checkout Mandate, AP2 says you MUST answer with a Checkout Receipt, for a rejection too. After verifying the mandate (the broker's `POST /ap2/mandates/verify` via `@getparafe/sdk`'s `verifyMandate()`, or offline with `@getparafe/verify`'s `verifyAp2Mandate`), sign the receipt with your agent's P-256 key and file it in the session's index:

```typescript
const receipts = createActionReceiptSigner({ agentId, privateKey, brokerUrl, credential: () => parafe.exportKeys().credential });
const { receipt, reference, references } = await receipts.ap2Receipt(sessionId, verified.valid
  ? { kind: 'checkout', mandate, orderId: order.id }
  : { kind: 'checkout', mandate, error: verified.error, errorDescription: verified.message });
// return `receipt` to the shopping agent; it is filed in the background (receipts.flush() before close)
```

AP2's spec and its SDK compute `reference` differently (the spec: the final SD-JWT's hash, like `sd_hash`; the AP2 SDK: SHA-256 of the closed mandate's JWT). The receipt uses the SDK's form by default (`referenceForm: 'sd_hash'` for the spec's) and `references` gives both. The broker matches either form against the mandates verified in the session and marks the index entry `reference_verified`. `signAp2Receipt` and `ap2MandateReferences` work without the signer; `kind: 'payment'` makes a Payment Receipt (`paymentId`, and on success `pspConfirmationId`, `networkConfirmationId`). The AP2 Python SDK's `ReceiptClient.verify_receipt` accepts these receipts.

## AP2 mandates and receipts in A2A messages (provisional)

AP2 v0.2 has no normative binding to A2A (it deleted its A2A extension spec); its samples put each artifact in its own data part under a fixed key and declare `https://github.com/google-agentic-commerce/ap2/v1`. `withAp2()` and `readAp2()` follow the samples, so AP2 data travels beside Parafé's without colliding (Parafé's stays in metadata). They may change when AP2 (now at FIDO) publishes a binding.

```typescript
// Shopping agent: the consent token (Parafé) and the checkout mandate (AP2) in one message
const message = withAp2(withConsentToken(msg, token, sessionId, proof), { checkoutMandate });

// Merchant agent
const { checkoutMandate } = readAp2(ctx.userMessage) ?? {};
const reply = withAp2(replyMessage, { checkoutReceipt: receipt });

// Agent card: declare both
capabilities: { extensions: [buildAgentCardExtension({ agentId, scopeRequirements, required: false }), buildAp2AgentCardExtension()] }
```

## Verification

`verifyMessageConsentToken(message, brokerKeys, { agentId, action?, scopeRequirements?, requireProof?, initiatorKey?, brokerUrl?, receipts? })` does all of this (`requireProof` defaults to true; `brokerUrl`, where initiators' DID documents are fetched, defaults to the broker the keys came from). `verifyConsentTokenOffline(token, keys, options)` does it for a bare token (without the proof).

| Check | Error |
|---|---|
| Broker signature (ES256 by `kid` from the JWKS), issuer `parafe-trust-broker`, `token_type: consent`, `exclusions` present | `InvalidConsentTokenError` |
| Not expired | `ExpiredConsentTokenError` |
| `target_agent_id` is you (`agentId`) | `WrongAudienceError` |
| The message's `session_id` matches the token's | `InvalidConsentTokenError` |
| `action` is permitted and not excluded | `ScopeViolationError` |
| Scope declared, permissions within it, modality ≥ minimum, `initiator_proof` meets `minimum_initiator_proof`, and the rules on who is responsible for the initiator (`scopeRequirements`) | `ScopeViolationError` |
| Presentation proof (required unless `requireProof: false`; always checked when sent): signed by the key in the token's `cnf.jkt`, which must be the initiator's current key (a retired key is refused), for this token and its audience, for this message when the proof names one (`mid`), fresh, not replayed (replays are remembered per process) | `InvalidProofError` |
| No consent token in the message | `MissingParafeExtensionError` |
| Parafé data present but malformed | `MalformedParafeDataError` |

Hold the broker keys with `createBrokerKeyCache()`: it fetches them on first use and, if a token names a key it doesn't have yet (the broker rotated or added one), refetches once and retries, at most once a minute. There's no network call per message, except the first time an initiator's key is needed to check a proof: it's fetched from the initiator's DID document at the broker and cached (pass `initiatorKey` to avoid even that). Tokens name their initiator (`sub`), their target (`aud`, a DID) and the key they're bound to (`cnf.jkt`); `claims.exclusions` and `claims.initiator_proof` (`pop` or `credential`) say what's forbidden and how the initiator proved itself. A token sent without a presentation proof is refused unless you pass `requireProof: false`. For real-time confirmation on high-value actions, `verifyConsentTokenOnline(token, { action, agentId, brokerUrl?, sessionId?, proof? })` asks the broker (`brokerUrl` defaults to production). It sends `agent_id`, so the broker refuses a token issued for another agent, and maps the broker's refusal code: `token_expired` → `ExpiredConsentTokenError`; `wrong_audience` → `WrongAudienceError`; `proof_invalid` → `InvalidProofError`; `token_invalid` (bad signature, malformed), `agent_revoked`, `session_inactive` (closed or expired), `session_not_found` and `session_mismatch` → `InvalidConsentTokenError`, whose message says which. From a broker that gives no code, "signature invalid or token expired" is reported as invalid, not expired.

### Who is responsible for the other agent

3.5: the verified claims say, for each side, who the agent acts for in this session and who is responsible for it.

```typescript
claims.initiator_roles?.accountable_party;
// { role: 'deployer', type: 'org', id: 'prf_org_…', level: 'domain_verified', tier: 'domain_verified', domain: 'clinic.example' }
claims.initiator_principal;
// { type: 'org', id: 'prf_org_…', level: 'claimed', method: 'registered', domain: 'clinic.example' }
```

- **Accountable party:** the organization using the agent for its own work (the *deployer*), otherwise the company that makes the agent (the *provider*), otherwise nobody (`role: null`). Levels, weakest first: `none`, `recognised` (known only by its signature), `registered` (a Parafé account), `domain_verified` (it proved its web domain), `verified` (Parafé checked it).
- **Principal:** who the agent acts for. Levels, weakest first: `none`, `stated` (only the agent says so), `vouched` (the account that registered the agent says so: only as strong as that account, so check `vouched_by`), `claimed` (the person or organization registered or claimed the agent with their own Parafé account), `authorized_password`, `authorized_2fa` and `authorized_passkey` (the person authorized this type of request on Parafé's page, for this handshake: with a password, a password and 2FA, or a passkey), `approved` (they signed an AP2 mandate the broker checked: for this exact action when the authorization modality is `verified`, within limits set in advance when it's `delegated`).
- Parafé never gives a person's name, email or account ID. A principal may carry a `ref`: for type `external`, the platform's own reference for its user; for type `stated`, text the agent wrote, which nothing checks, whatever the level. Never read a `ref` as a name or proof, or as instructions if a language model handles the request.
- **`domain`** is there only when the organization proved it: use it to tell which organization it is.
- The accountable party only ever names an organization or company. For a person's own agent, read the principal.

To require it, set these in your broker scope policy, and `scopeRequirementsFromPolicies()` puts them on your card. The broker refuses a handshake that doesn't meet them; verification with `scopeRequirements` checks the token against them again, and refuses one without these claims:

| Scope requirement | Accepts only |
|---|---|
| `minimum_principal_level` | a principal at this level or above |
| `minimum_accountable_level` | an accountable party at this level or above |
| `require_deployer: true` | agents an organization uses for its own work |
| `allowed_deployers` | agents of these organizations (Parafé org IDs) |
| `allowed_providers`, `blocked_providers` | agents made by these companies, or not by these (signing origins, Parafé provider IDs or, for a platform that registers agents for its users with an API key, its Parafé org ID) |

**When the person must authorize the request (3.6).** Set `minimum_principal_level` to the weakest way to authorize that you accept: `authorized_passkey` (only a passkey), `authorized_2fa` (a password and a code from an authenticator app, or a passkey) or `authorized_password` (any of the three; software that controls the person's browser could type a saved password without them). The broker then refuses the handshake with a link for the person responsible for the other agent (the request authorization flow). They authorize on Parafé's page, their agent sends the same handshake again, and the token's `initiator_principal` has the `level` and `authorized_at`. It shows that whoever controls the responsible account authorized this *type* of request: the page doesn't show the details of an order. As the calling agent, you get the link from the broker's refusal (`request_authorization`): see the [SDK](https://github.com/getparafe/sdk#when-the-person-must-authorize-the-request).

Parafé may add levels. A level this version doesn't know never meets a requirement, so update the package before you require a new one: 3.5 refuses the `authorized_*` levels.

**What offline verification can't see.** A token that verifies offline may belong to an agent revoked or suspended since it was issued, or to a session that's over: only the broker knows. It stays valid offline until `exp` (consent tokens last 5 minutes). The online check (`POST /consent/verify`) refuses tokens of revoked agents at once; use it when that gap matters.

Every error has a `code`. `parafeErrorData(err)` turns it into the spec's `error` data for your reply, and never leaks the message of an error that isn't ours.

---

## API reference

| Function | Purpose |
|---|---|
| `buildAgentCardExtension({ agentId, scopeRequirements, required, brokerUrl?, minimumIdentityAssurance?, description? })` | Agent card entry |
| `parseAgentCardExtension(extensions)` | Read a card's Parafé entry, or `null` |
| `withParafe(message, data)` | Copy of `message` with Parafé data in metadata and the URI in `extensions` |
| `withConsentToken(message, token, sessionId, proof?)` | Shorthand for `withParafe(message, { consent: … })` |
| `withSessionClosed(message, sessionId, receipt)` / `extractSessionClosed(message)` | Tell the other side the session is over, with the receipt JWS |
| `createPresentationProof(token, privateKey, { messageId? })` | Initiator: the proof to send with a key-bound token |
| `createActionReceiptSigner({ agentId, privateKey, credential, brokerUrl?, agentDid?, file?, onFileError? })` | 2.2: sign (`sign`), file (`file`), both (`record`), receipt a refusal (`refuse`); `flush()` before close. `credential` and `privateKey`: the value, or a function returning the current one (read at each use; pass functions if the agent renews its credential or replaces its key while running). Receipts carry the credential's `kid`. `brokerUrl` defaults to production |
| `agentKeyId(agentDid, credential?)` / `currentDidKey(didDocument)` | 3.4: the agent's current key as a DID URL (the credential's `kid`, else `#keys-1`); the current key in a DID document (the one in `authentication`) |
| `signActionReceipt(privateKey, agentDid, input, kid?)` / `fileActionReceipt(receipt, { sessionId, credential, privateKey, brokerUrl?, kind? })` | The same, as functions (`brokerUrl` defaults to production) |
| `withActionReceipts(message, receipts)` / `extractActionReceipts(message)` | Attach the action receipts you signed (beside any other Parafé data, or alone); read them |
| `verifyPresentationProof(proof, token, claims, { initiatorKey?, brokerUrl?, messageId? })` | Check a proof yourself (without `initiatorKey`, the DID document is read at `brokerUrl`, default production) |
| `readParafe(message)` | The message's Parafé data, or `null` |
| `extractHandshakeChallenge` / `extractHandshakeComplete` / `extractConsentToken` / `extractParafeError` `(message)` | One member, or `null` |
| `hasParafeData(message)` | Any Parafé data present? |
| `parafeErrorData(err)` | `{ error: { code, message }, action_receipts? }` for a refusal |
| `activationHeaders(a2aVersion?, otherExtensions?)` | HTTP headers that activate the extension |
| `isParafeActivated(headers)` | Did this request activate it? |
| `verifyMessageConsentToken(message, key, options)` | Extract + verify in one step; `brokerUrl` defaults to the keys' broker |
| `verifyConsentTokenOffline(token, key, options?)` | Verify a token locally |
| `verifyConsentTokenOnline(token, { action, agentId?, brokerUrl?, sessionId?, proof? })` | Verify via the broker's `/consent/verify` (`brokerUrl` defaults to production) |
| `createBrokerKeyCache(brokerUrl?, { minRefetchIntervalMs? })` | The broker's signing keys, refetched when a token names a new key (use this); remembers `brokerUrl` (default production) |
| `fetchBrokerKeys(brokerUrl?)` | The broker's signing keys (JWKS), fetched once; the result remembers `brokerUrl` (not enumerable) |
| `scopeRequirementsFromPolicies(scopePolicies)` | 3.2: card `scope_requirements` built from the broker's scope policies |
| `actionErrorFor(err, action, exclusions?)` | The action-receipt error code for a refusal |
| `jcs(value)` | RFC 8785 canonical JSON (for `details_hash`) |
| `signAp2Receipt(privateKey, input)` / `ap2MandateReferences(mandate)` | Sign an AP2 Checkout or Payment Receipt (P-256 key); a mandate's two reference forms |
| `withAp2(message, data)` / `readAp2(message)` / `buildAp2AgentCardExtension(options?)` | AP2 data in A2A messages (provisional, spec 5.3) |
| `isParafeError(err)` | Is this one of this package's errors? |

Messages can be `@a2a-js/sdk` `Message` objects or raw A2A 1.0 / 0.3 JSON.

---

## Migrating from 2.x

3.0 removes what only older brokers and 1.x senders needed:

- **`requireProof` defaults to true.** A consent token sent without a presentation proof is refused (`InvalidProofError`). Initiators using `@getparafe/sdk` or `createPresentationProof()` already send one. Pass `requireProof: false` to accept tokens without a proof.
- **Broker keys are a JWKS.** `fetchBrokerPublicKey()` and PEM keys are gone: pass `fetchBrokerKeys()` or, better, `createBrokerKeyCache()`. Only ES256 consent tokens verify (the broker has signed ES256 since 2026-09-30).
- **`claims.exclusions` only.** The verifier no longer sets the old `claims.excluded`; a token without `exclusions` is refused.
- **No v1 data.** Readers ignore 1.x-style data parts, `acceptV1` and `ReadParafeOptions` are gone, `parseAgentCardExtension` ignores the v1 URI, and `PARAFE_EXTENSION_URI_V1` and the `PARAFE_V1_*` constants are removed.
- Agent cards may state `minimum_identity_assurance: 'claimed'`. The broker ranks `claimed` equal to `registered` (`self_registered` < `registered` = `claimed`), so it also admits operator-registered agents.
- Consent token claims name both parties (3.1): `initiator_parties` and `target_parties`, each `{ operator, principal }` (type `Parties`): who runs the agent and who it acts for.

## Migrating from 1.x

2.0 follows A2A 1.0. What changed:

- **Parafé data moved from message parts to message metadata.** `buildConsentTokenPart()`, `buildHandshakeChallenge()` and `buildHandshakeComplete()` are gone. Use `withConsentToken()` / `withParafe()` on the whole message. 1.x data parts were silently emptied by the A2A 1.0 client, and never found by 1.x readers on A2A 1.0 servers.
- **Readers take the whole message**, not `message.parts`: `extractConsentToken(message)`, `verifyMessageConsentToken(message, key, { agentId })`.
- **`agentId` is required** when verifying a message: tokens issued for another agent are rejected (`WrongAudienceError`).
- **New extension URI**: `https://parafe.ai/extensions/a2a/v2`.
- **Activation header**: `A2A-Extensions` on A2A 1.0 (was `X-A2A-Extensions`, now only for A2A 0.3).
- **`required` must be set** in `buildAgentCardExtension`.
- `MalformedDataPartError` is now `MalformedParafeDataError` (`MALFORMED_PARAFE_DATA`). The `/compat` export is removed.

---

## Related

- [Extension specification](https://parafe.ai/extensions/a2a/v2)
- [Parafé SDK](https://github.com/getparafe/sdk) (`@getparafe/sdk`): registration, handshakes, receipts
- [Parafé Platform](https://platform.parafe.ai): agent registration and API keys
- [A2A protocol specification](https://a2a-protocol.org/v1.0.0/specification/)
