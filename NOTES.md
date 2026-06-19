# Design notes & POV

A short reflection on how this PoC was built, the decisions that shaped it, and where the
pattern it demonstrates actually belongs in production.

## Design decisions

**Custom authorization server instead of an off-the-shelf one.** The deciding factor was
CIMD. It's `draft-ietf-oauth-client-id-metadata-document-00`, and no OSS or SaaS AS supports
it yet. Reaching for Keycloak/Auth0/etc. would have meant writing a CIMD shim *anyway* and
then fighting the host's assumptions. A ~200-line Starlette AS gave full, correct control over
the exact spec surface I wanted to demonstrate (CIMD validation, the `resource` parameter,
audience-bound JWTs) and let the whole thing run as one command. The trade-off — I'm not
exercising a battle-tested AS — is acceptable for a *spec demonstration*, and would be the
wrong call for anything real (see POV).

**Lean on FastMCP for the resource-server half; hand-roll the AS half.** The MCP Python SDK
already implements the resource-server mechanics correctly: it auto-serves RFC 9728 Protected
Resource Metadata and emits the `401 WWW-Authenticate` challenge with `resource_metadata`. So
the resource server is mostly configuration plus one custom `TokenVerifier`. That kept the
hand-written, security-sensitive code concentrated in two places — the AS and the verifier —
which are exactly the places worth scrutinizing.

**`http://localhost` everywhere, headless auto-approved consent.** Both are *deliberate
deviations* documented in the README, chosen so the demo runs with zero setup and no browser.
The spec mandates HTTPS for AS endpoints and the CIMD `client_id` URL; localhost redirect URIs
are already spec-permitted, and the SDK's `AnyHttpUrl` accepts `http`, so no patching was
needed. The consent screen is replaced by a fixed demo subject. Neither weakens the parts the
PoC is actually trying to prove (audience binding, PKCE, CIMD, scope/step-up).

**Scope model: resource gate + in-tool enforcement + step-up.** The SDK enforces
`required_scopes` globally at the transport, not per-tool. Rather than fight that, I used
`mcp:connect` as the resource-level gate (also what PRM advertises) and enforced
`weather:read` *inside* the protected tool via `get_access_token()`. The happy path then
faithfully demonstrates the spec's step-up: first token gets the base scope, the protected
call returns `insufficient_scope`, the client re-runs the flow asking for more, and retries.
This was the one place where understanding the framework's actual behavior changed the design.

**Concentrate the security-critical logic and test it directly.** CIMD validation (client_id
== document URL, redirect_uri must be listed, required fields, an SSRF host allowlist), PKCE
S256 verification, single-use/expiring codes, and audience/issuer/expiry checks in the
verifier each get focused unit tests, on top of a real-subprocess end-to-end test. The e2e
test runs the actual `python -m mcp_auth.demo` and asserts the handshake milestones — so the
"single command works" claim is itself under test.

## How the agent collaboration went

- **Requirements before strategy.** The first move was to pin down the genuinely open choices
  (custom AS vs. off-the-shelf, language, TLS posture, consent model) rather than assume them.
  Those four answers determined most of the architecture.
- **Read the SDK before committing to a scope design.** The per-tool vs. transport-level scope
  distinction wasn't obvious from the spec; it came from inspecting how `RequireAuthMiddleware`
  and PRM derivation actually work. The plan was refined *after* that discovery, not before.
- **Iterate against real failures.** A few concrete errors drove fixes — a README-before-build
  ordering bug, a leftover nonsense expression in `_granted_scope`, and a FastMCP session
  manager that can only start once per process (resolved with a `lifespan=False` test path).
  Each was a real signal, not a guess.
- **One gap.** Original plan called for an independent second-opinion review via a named
  `reviewer` subagent that wasn't available in my environment. Instead I did a focused
  spec-conformance self-review, but an independent pass is still
  runnable via `/code-review`.

## POV: when does this pattern make sense in the real world?

The pattern here is **treating an MCP server as a first-class OAuth 2.1 resource server with
audience-bound tokens, and letting clients self-register via CIMD.** A clear-eyed take:

**It's the right pattern when:**

- **You expose tools that touch real user data or perform privileged actions.** The moment an
  MCP tool can read a mailbox, move money, or hit an internal API, you want exactly this:
  per-request token validation, audience binding so a token minted for service A can't be
  replayed against service B, and scopes so a connection can't silently do more than it asked.
- **You're integrating with an existing identity provider.** The spec is deliberately a thin
  layer over standard OAuth 2.1 + RFC 8414/8707/9728. If you already run an IdP, the
  resource-server half is mostly configuration — you're reusing infrastructure, not inventing
  auth.
- **Many clients, unknown in advance.** This is CIMD's whole reason to exist. An ecosystem of
  third-party MCP clients you can't pre-register makes a URL-as-identity scheme attractive
  versus per-client Dynamic Client Registration.

**Be cautious when:**

- **Local, single-user, or trusted-network tools.** A personal MCP server reading your own
  filesystem doesn't need an authorization server. The ceremony buys nothing and adds a lot of
  moving parts.
- **CIMD specifically is still early.** It's a `-00` draft with thin ecosystem support and real
  open questions (SSRF on fetch, key rotation, document-trust policy, caching/availability of
  the client document). For production today I'd lean on a real IdP with DCR or pre-registered
  clients and treat CIMD as forward-looking — adopt it when the draft and tooling mature.
- **You can't run a real AS.** The custom AS here is a *teaching artifact*. In production the
  authorization server should be a hardened, audited system (managed IdP or a mature OSS one),
  never something hand-rolled.

**The durable lesson, independent of CIMD's maturity:** the audience-binding + resource-server
discipline is the part worth adopting now. The biggest realistic risk with MCP tools is a
**confused-deputy / token-replay** problem — an access token leaking from one server and being
reused against another. Audience-bound tokens plus strict `aud` validation at every resource
server is the concrete defense, and it's cheap to do correctly. That's the piece I'd carry into
any real MCP deployment even if I dropped everything else in this PoC.
