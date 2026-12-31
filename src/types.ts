// ---------------------------------------------------------------------------
// Minimal A2A shapes. Structural on purpose: works with @a2a-js/sdk types,
// other SDKs, and raw A2A 1.0 or 0.3 JSON alike. Only the fields Parafe
// touches are declared.
// ---------------------------------------------------------------------------

/** Any A2A message: an @a2a-js/sdk `Message`, or A2A 1.0 / 0.3 wire JSON. */
export interface A2AMessageLike {
  metadata?: Record<string, unknown> | null | undefined;
  extensions?: readonly string[] | null | undefined;
  parts?: readonly unknown[] | null | undefined;
}

// ---------------------------------------------------------------------------
// Parafe message data — the object at message.metadata[PARAFE_EXTENSION_URI].
// Shapes defined in the extension specification at PARAFE_EXTENSION_URI.
// ---------------------------------------------------------------------------

/**
 * `handshake_challenge`: sent by the client (initiating agent) to the agent
 * to start the handshake.
 */
export interface HandshakeChallengePayload {
  /** Handshake reference ID from the Parafe broker. */
  handshake_id: string;
  /** Cryptographic challenge nonce (64 hex characters). */
  challenge: string;
  /** Parafe agent ID of the initiating agent. */
  initiator_agent_id: string;
  /** URL of the Parafe broker that issued this challenge. */
  broker_url: string;
  /** The scope being requested for this interaction. */
  requested_scope: string;
  /** Specific permissions requested (optional, defaults to the scope's declared permissions). */
  requested_permissions?: string[];
}

/**
 * `handshake_complete`: sent by the agent back to the client after completing
 * the handshake with the broker.
 */
export interface HandshakeCompletePayload {
  /** Handshake reference ID. */
  handshake_id: string;
  /** Outcome of the handshake. */
  status: 'authenticated' | 'rejected' | 'error';
  /** Parafe session ID (present when status is 'authenticated'). */
  session_id?: string | undefined;
  /** Broker-signed JWT consent token (present when status is 'authenticated'). */
  consent_token?: string | undefined;
  /** Error code (present when status is 'rejected' or 'error'). */
  error_code?: string | undefined;
  /** Human-readable error message. */
  error_message?: string | undefined;
}

/**
 * `consent`: sent by the client in every message after the handshake.
 */
export interface ConsentTokenPayload {
  /** Broker-signed JWT consent token. */
  token: string;
  /** Session ID linking this interaction to the authenticated session. */
  session_id: string;
  /**
   * Presentation proof (2.1): a short JWT signed with the initiator's key,
   * showing the token is presented by the key it is bound to (`cnf.jkt`).
   * Create it with createPresentationProof().
   */
  proof?: string | undefined;
}

/**
 * `session_closed` (2.1): sent by the participant that closed the session, so
 * the other side knows it's over and holds the receipt.
 */
export interface SessionClosedPayload {
  session_id: string;
  /** The session receipt: a compact JWS signed by the broker. */
  receipt: string;
}

/** Error codes an agent reports in Parafe `error` data. */
export type ParafeErrorCode =
  | 'MISSING_PARAFE_EXTENSION'
  | 'MALFORMED_PARAFE_DATA'
  | 'INVALID_CONSENT_TOKEN'
  | 'WRONG_AUDIENCE'
  | 'EXPIRED_CONSENT_TOKEN'
  | 'SCOPE_VIOLATION'
  | 'INVALID_PROOF';

/**
 * `error`: sent by an agent when it refuses an action for a Parafe reason.
 */
export interface ParafeErrorPayload {
  code: ParafeErrorCode;
  message: string;
}

/** One Parafé member. A message's Parafé data has at most one. */
export type ParafeMessageMember =
  | { handshake_challenge: HandshakeChallengePayload }
  | { handshake_complete: HandshakeCompletePayload }
  | { consent: ConsentTokenPayload }
  | { session_closed: SessionClosedPayload }
  | { error: ParafeErrorPayload };

/**
 * The Parafe data carried in a message, at message.metadata[PARAFE_EXTENSION_URI]:
 * exactly one member, optionally with `action_receipts` (2.2) beside it, or
 * `action_receipts` alone. `action_receipts` are action receipt JWSs the sender
 * signed for what it did or refused (e.g. every action of one turn).
 */
export type ParafeMessageData =
  | (ParafeMessageMember & { action_receipts?: string[] | undefined })
  | { action_receipts: string[] };

// ---------------------------------------------------------------------------
// AgentCard types.
// ---------------------------------------------------------------------------

/** Scope requirement declared in an AgentCard extension params block. */
export interface ScopeRequirement {
  /** Permitted actions within this scope. */
  permissions: string[];
  /** Minimum authorization modality required (weakest to strongest; delegated and verified mean a broker-checked AP2 mandate). */
  minimum_authorization_modality: 'autonomous' | 'attested' | 'delegated' | 'verified';
  /**
   * Require the initiator to have proved it holds its key ('pop') when the
   * token was issued, not just shown its credential. The broker enforces this
   * too when it's in the agent's registered scope policy.
   */
  minimum_initiator_proof?: 'pop' | 'credential';
  /**
   * Floors on the initiator's reputation signals (2.2; broker B18). Declared
   * here so clients know before they ask; the broker enforces them when they
   * are in the agent's registered scope policy (a consent token can't carry them).
   */
  minimum_tenure_days?: number;
  minimum_session_completion_rate?: number;
  maximum_denied_requests_30d?: number;
  minimum_unique_counterparties?: number;
  minimum_handshake_success_rate?: number;
  /**
   * 3.2: who the initiator must be, so clients know before they ask. The broker
   * enforces these when they are in the agent's registered scope policy.
   * Identity assurance, weakest to strongest: self_registered < registered = claimed.
   */
  minimum_identity_assurance?: 'self_registered' | 'registered' | 'claimed';
  /** Verification tier of the person or org behind the initiator, weakest to strongest. */
  minimum_verification_tier?: 'unverified' | 'email_verified' | 'domain_verified' | 'org_verified';
  /**
   * 3.5 (broker SPEC-005): who must be responsible for the initiator. A consent
   * token carries these facts, so verification with `scopeRequirements` checks
   * them again. How strongly it must be proven who the initiator acts for:
   */
  minimum_principal_level?: PrincipalLevel;
  /** How well Parafé must know the organization or company responsible for the initiator. */
  minimum_accountable_level?: AccountableLevel;
  /** Only agents an organization uses for its own work. */
  require_deployer?: boolean;
  /** Only agents of these organizations (Parafé org IDs). */
  allowed_deployers?: string[];
  /** Only agents made by these companies (signing origins, Parafé provider IDs or, for a platform that registers agents for its users with an API key, its Parafé org ID). */
  allowed_providers?: string[];
  /** No agents made by these companies. */
  blocked_providers?: string[];
  /** Actions never granted in this scope. */
  exclusions?: string[];
  /**
   * 3.2: the AP2 mandate issuers this scope trusts for 'delegated' and 'verified',
   * by RFC 7638 key thumbprint (`jkt`). The keys themselves are in the broker's
   * scope policy (`GET /agents/{id}/scope-policies`).
   */
  trusted_issuers?: TrustedIssuerRef[];
}

/** A trusted AP2 mandate issuer, named by its key thumbprint. */
export interface TrustedIssuerRef {
  name?: string;
  iss?: string;
  kid?: string;
  /** RFC 7638 thumbprint of the issuer's public key. */
  jkt: string;
}

/** A broker scope policy (the value per scope of `GET /agents/{id}/scope-policies`). */
export interface ScopePolicyLike {
  permissions?: string[];
  exclusions?: string[];
  minimum_authorization_modality?: ScopeRequirement['minimum_authorization_modality'];
  minimum_identity_assurance?: ScopeRequirement['minimum_identity_assurance'];
  minimum_verification_tier?: ScopeRequirement['minimum_verification_tier'];
  minimum_initiator_proof?: ScopeRequirement['minimum_initiator_proof'];
  minimum_principal_level?: PrincipalLevel;
  minimum_accountable_level?: AccountableLevel;
  require_deployer?: boolean;
  allowed_deployers?: string[];
  allowed_providers?: string[];
  blocked_providers?: string[];
  minimum_tenure_days?: number;
  minimum_session_completion_rate?: number;
  maximum_denied_requests_30d?: number;
  minimum_unique_counterparties?: number;
  minimum_handshake_success_rate?: number;
  ap2_trusted_issuers?: Array<{ jwk: JsonWebKeyLike; kid?: string; iss?: string; name?: string }>;
  [key: string]: unknown;
}

/** The params block inside a Parafe AgentCard extension entry. */
export interface ParafeExtensionParams {
  /** Parafe agent ID of this agent. */
  agent_id: string;
  /** URL of the Parafe broker this agent uses. */
  broker_url: string;
  /** Minimum identity assurance accepted. */
  minimum_identity_assurance: 'self_registered' | 'registered' | 'claimed';
  /** Scope requirements keyed by scope name. */
  scope_requirements: Record<string, ScopeRequirement>;
}

/** The Parafe extension entry for an AgentCard's capabilities.extensions array. */
export interface ParafeAgentCardExtension {
  /** PARAFE_EXTENSION_URI. */
  uri: string;
  required: boolean;
  description?: string | undefined;
  params: ParafeExtensionParams;
}

/** Options for building an AgentCard extension entry. */
export interface BuildAgentCardOptions {
  /** Your Parafe agent ID. */
  agentId: string;
  /** Scope requirements to declare. */
  scopeRequirements: Record<string, ScopeRequirement>;
  /**
   * true: serve no request without Parafe. A2A 1.0 servers (including @a2a-js/sdk)
   * reject requests that don't activate the extension, before your code runs.
   * false: also serve callers without Parafe; you must check consent yourself
   * for every action inside a Parafe scope.
   */
  required: boolean;
  /** Parafe broker URL. Defaults to DEFAULT_BROKER_URL. */
  brokerUrl?: string;
  /** Minimum identity assurance accepted. Defaults to 'self_registered'. */
  minimumIdentityAssurance?: 'self_registered' | 'registered' | 'claimed';
  /** Optional description. */
  description?: string;
}

// ---------------------------------------------------------------------------
// Consent token types.
// ---------------------------------------------------------------------------

/**
 * Broker SPEC-002: who runs an agent (operator) and who it acts for
 * (principal). A person's user ID is never shown: a personal operator or
 * principal has `type` only; an org has `id`; an external principal (one of a
 * platform's users) has the platform's opaque `ref`.
 */
export interface Parties {
  operator: { type: 'personal' | 'org'; id?: string } | null;
  principal: { type: 'personal' | 'org' | 'external'; id?: string; ref?: string } | null;
}

/**
 * Broker SPEC-005: how strongly it is proven who an agent acts for, weakest first:
 * `none` (nobody named) < `stated` (only the agent says so) < `vouched` (its
 * operator says so: only as strong as the operator) < `claimed` (the person or
 * org registered or claimed the agent with their own Parafé account) <
 * `authorized_password` < `authorized_2fa` < `authorized_passkey` (the person
 * authorized this type of request on Parafé's page, for this one handshake: with a
 * password, a password and 2FA, or a passkey; the request authorization flow) <
 * `approved` (they signed an AP2 mandate the broker checked: for this exact action,
 * or for limits set in advance when the modality is `delegated`). Parafé may add
 * levels: treat one you don't know as not meeting your requirement.
 */
export type PrincipalLevel =
  | 'none' | 'stated' | 'vouched' | 'claimed'
  | 'authorized_password' | 'authorized_2fa' | 'authorized_passkey'
  | 'approved' | (string & {});

/** Broker SPEC-005: who an agent acts for in one session. Never a person's name or account ID; `ref` is not checked. */
export interface SessionPrincipal {
  /** `external`: one of a platform's users. `stated`: only named by the agent. null: nobody. */
  type: 'personal' | 'org' | 'external' | 'stated' | (string & {}) | null;
  /** An org's Parafé ID. */
  id?: string;
  /** An org's web domain, once it has proved it. */
  domain?: string;
  /** `external`: the platform's opaque reference for its user. `stated`: text the agent wrote. Not checked, whatever the level: never a name, proof or instructions. */
  ref?: string;
  level: PrincipalLevel;
  /** How it is known: the operator registered it, the principal claimed or registered the agent, or the agent stated it. */
  method: 'operator' | 'claim' | 'registered' | 'stated' | (string & {}) | null;
  /** Level `vouched`: who says so. */
  vouched_by?: { type: string; id?: string; domain?: string };
  /** Level `approved`: what shows it. */
  approved_by?: 'ap2_mandate' | (string & {});
  /** When the person authorized this request on Parafé's page (ISO 8601), if they did. */
  authorized_at?: string;
}

/**
 * Broker SPEC-005: how well Parafé knows the party responsible for an agent,
 * weakest first: `none` (nobody is) < `recognised` (a provider known only by its
 * signature) < `registered` (a Parafé account) < `domain_verified` (it proved its
 * web domain) < `verified` (Parafé checked it). Treat a level you don't know as
 * not meeting your requirement.
 */
export type AccountableLevel = 'none' | 'recognised' | 'registered' | 'domain_verified' | 'verified' | (string & {});

/** Broker SPEC-005: the company that makes an agent. */
export interface AgentProvider {
  /** How it is known: its signature on the registration, its org's account, or as the operator that registered the agent for its user. */
  source: 'signature' | 'org' | 'operator' | (string & {});
  id?: string;
  /** Only a name Parafé set or checked. */
  name?: string;
  /** The origin whose key signed the registration. */
  origin?: string;
  type?: 'org' | (string & {});
  org_id?: string;
  tier?: string;
  level: AccountableLevel;
  /** `active`, or a status that means Parafé no longer accepts it: then it isn't the accountable party. */
  status: string;
  /** Its web domain, once proved. */
  domain?: string;
}

/** Broker SPEC-005: the organization using an agent for its own work. */
export interface AgentDeployer {
  type: 'org' | (string & {});
  id: string;
  tier: string;
  /** Its web domain, once proved. */
  domain?: string;
}

/** Broker SPEC-005: who is responsible for an agent: its deployer, else its provider, else nobody (`role: null`, level `none`). */
export interface AccountableParty {
  role: 'deployer' | 'provider' | (string & {}) | null;
  level: AccountableLevel;
  type?: string;
  id?: string;
  tier?: string;
  /** Its web domain, once proved: the way to tell which organization it is. */
  domain?: string;
  /** A provider: false when Parafé knows it only by its signature. */
  enrolled?: boolean;
  /** A provider's name, only when Parafé set or checked it. */
  name?: string;
  /** A provider's signing origin. */
  origin?: string;
}

export interface AgentRoles {
  provider: AgentProvider | null;
  deployer: AgentDeployer | null;
  accountable_party: AccountableParty;
}

/**
 * Decoded and verified claims from a Parafe consent token JWT.
 * Matches the shape produced by the broker's createConsentToken() in src/crypto/jwt.js.
 */
export interface ParafeConsentClaims {
  /** The requested scope name (e.g. "flight-rebooking"). Single string, not an array. */
  scope: string;
  /** Array of permitted actions within this scope. */
  permissions: string[];
  /** Explicitly excluded actions. */
  exclusions: string[];
  /** 2 for key-bound tokens. */
  ver?: number;
  /** Initiator agent ID (v2). */
  sub?: string;
  /** Target agent DID (v2). */
  aud?: string;
  /** The key the token is bound to: RFC 7638 thumbprint of the initiator's registered key (v2). */
  cnf?: { jkt: string };
  /** Random token ID (v2). */
  jti?: string;
  /** How the initiator proved itself when the token was issued: 'pop' or 'credential'. */
  initiator_proof?: 'pop' | 'credential';
  initiator_proof_at?: number;
  /** The session ID this token belongs to. */
  session_id: string;
  /** Always "consent" for consent tokens. */
  token_type: 'consent';
  /** Authorization modality. */
  authorization_modality: 'autonomous' | 'attested' | 'delegated' | 'verified';
  /**
   * Broker B8: the AP2 mandates behind 'delegated' / 'verified', by hash both
   * ways (`closed_jwt`: SHA-256 of the closed mandate JWT; `sd_hash`: the spec's).
   */
  mandate_refs?: { family: 'checkout' | 'payment'; closed_jwt: string; sd_hash: string }[];
  /** Agent ID of the handshake initiator. */
  initiator_agent_id: string | null;
  /** Agent ID of the handshake target — the agent this token was issued for. */
  target_agent_id: string | null;
  /** Broker SPEC-002: the initiator's operator and principal. */
  initiator_parties?: Parties;
  /** Broker SPEC-002: the target's operator and principal. */
  target_parties?: Parties;
  /** 3.5 (broker SPEC-005): who the initiator acts for in this session, and how strongly that is proven. */
  initiator_principal?: SessionPrincipal;
  /** 3.5: who the target acts for. */
  target_principal?: SessionPrincipal;
  /** 3.5 (broker SPEC-005): the company that makes the initiator, the organization using it, and which of them is responsible for it. */
  initiator_roles?: AgentRoles;
  /** 3.5: the same for the target. */
  target_roles?: AgentRoles;
  /** Token this one was escalated from, if any. */
  parent_token_id?: string | null;
  /** Issued-at timestamp (seconds since epoch). */
  iat: number;
  /** Expiry timestamp (seconds since epoch). */
  exp: number;
  /** Always "parafe-trust-broker". */
  iss: 'parafe-trust-broker';
}

/**
 * Checks applied by verifyConsentTokenOffline() on top of signature and expiry.
 */
export interface VerifyConsentOptions {
  /** An action that must be in `permissions` and not in `exclusions`. */
  action?: string;
  /** Your own Parafe agent ID. The token's target_agent_id must match it. */
  agentId?: string;
  /** The session ID the token must belong to. */
  sessionId?: string;
  /**
   * Your declared scope requirements (the same object you put in your AgentCard).
   * When given, the token's scope must be declared, its permissions must be a subset
   * of that scope's permissions, and its modality must meet the scope's minimum.
   */
  scopeRequirements?: Record<string, ScopeRequirement>;
}

/**
 * Checks applied by verifyMessageConsentToken(). `agentId` is required: an agent
 * must never accept a token issued for a different agent.
 */
export interface VerifyMessageOptions extends Omit<VerifyConsentOptions, 'sessionId'> {
  agentId: string;
  /**
   * Require a presentation proof with the token (key binding). Default true:
   * a token sent without a proof is refused. A proof that is sent is always checked.
   */
  requireProof?: boolean;
  /**
   * The initiator's registered public key (JWK), to check the proof against.
   * If omitted, it's fetched from the initiator's DID document at the broker
   * (`brokerUrl`) and cached.
   */
  initiatorKey?: JsonWebKeyLike;
  /**
   * Broker URL for fetching the initiator's DID document. Defaults to the broker
   * the keys came from (fetchBrokerKeys(url) / createBrokerKeyCache(url)), else
   * DEFAULT_BROKER_URL (a JWKS you built yourself).
   */
  brokerUrl?: string;
  /**
   * 2.2: action receipts. When the consent check fails, an error receipt is
   * signed (and filed) and attached to the thrown error (`actionReceipt`;
   * parafeErrorData() returns it). When it passes, the result's
   * `completeAction()` signs (and files) the receipt for the outcome.
   */
  receipts?: import('./action-receipts.js').ActionReceiptSigner;
}

/** A public JWK (Ed25519 or P-256). */
export interface JsonWebKeyLike {
  kty: string;
  crv?: string;
  x?: string;
  y?: string;
  [key: string]: unknown;
}

/** The broker's signing keys, from fetchBrokerKeys(): its JWKS. */
export interface BrokerKeys {
  keys: Array<JsonWebKeyLike & { kid: string; alg?: string; status?: string }>;
  /**
   * The broker the keys came from, set by fetchBrokerKeys() (not enumerable: the
   * JWKS serializes unchanged). verifyMessageConsentToken() fetches DID documents
   * from it when `brokerUrl` isn't given.
   */
  readonly brokerUrl?: string;
}

/**
 * Options for online consent token verification via the Parafe broker.
 */
export interface VerifyOnlineOptions {
  /** Parafe broker URL. Defaults to DEFAULT_BROKER_URL. */
  brokerUrl?: string;
  /** The action to check permission for. Required by the broker. */
  action: string;
  /** The session ID to validate against. If omitted, extracted from the token's session_id claim. */
  sessionId?: string;
  /**
   * Your own Parafe agent ID. When given, the token's target_agent_id must match it:
   * it is sent to the broker (`agent_id`), which refuses another agent's token
   * (`wrong_audience`), and checked here too.
   */
  agentId?: string;
  /** The initiator's presentation proof, if it sent one; the broker checks it against the token's cnf.jkt. */
  proof?: string;
}
