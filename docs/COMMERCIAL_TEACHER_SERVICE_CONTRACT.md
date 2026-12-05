# Commercial integration contract for Teacher and Service

The synthetic candidate [#791](https://github.com/faariis7/ClassMesh/pull/791) at
`ee4b4255c8c06aa56ea9f8da0656933612c8d9ff` uses the native artifact selection
prerequisite [#788](https://github.com/faariis7/ClassMesh/pull/788) at
`b5c4704338e23fbafcb08c3074184302e0b69eed`. Its experimental feature defaults off.
Keep current Preview builds, installers and activation unchanged until a separately
reviewed production policy exists. The stack is the review unit for synthetic
licensing.

## Inputs and decisions

- Resolve the expected organization, product/license, device, enrolled role,
  CNG identity and pinned verification keys from the protected enrollment and
  release policy. A grant or ordinary-user process cannot select these inputs.
- Verify the exact signed grant and its device binding. Evaluate the verified
  term and features against a product policy that explicitly defines active,
  grace and perpetual behavior. An accepted checkpoint means advancement was
  valid. Runtime admission also requires the verified status, feature policy,
  current time evidence and a successfully retained checkpoint.
- Obtain time from an authenticated authority using a fresh one-use challenge
  and an authenticated local boot/monotonic context. The synthetic time
  adapter adds the full bounded round trip to issuer time. That conservative
  bound can expire eligibility early. A production policy needs a separately
  justified lower bound for asserting that a grant's start time has arrived.
  Stale, missing, conflicting or unauthenticated evidence denies new licensed
  work and emits a bounded diagnostic.
- Treat enrollment initialization as an explicit authorized operation. A
  missing or malformed checkpoint on an enrolled device enters recovery.
  It cannot trigger initialization or fall back to a working Preview path
  for a capability protected by the commercial policy.

## Durable advancement and recovery

Keep the DPAPI context bound to the intended Windows principal. The synthetic
adapter uses CurrentUser. Teacher and LocalSystem cannot share that ciphertext
as an authority bridge. DPAPI authenticates and encrypts bytes for its scope.
Authentic older ciphertext can still decrypt.

A production store needs a separate authenticated and rollback-resistant
generation/commitment reference with compare-and-swap. Serialize one update
per device/authority scope. Stage and flush the ciphertext before committing
its exact reference. Promote the staged ciphertext after that commit.

| Interruption | Recovery |
| --- | --- |
| Before committed reference moves | Use only the retained old reference and its exact blob. |
| After reference moves, before promotion | Select the staged blob only if its generation and ciphertext match the committed reference. |
| After promotion | Select the exact committed primary. |
| Missing reference, malformed state or mismatched blobs | Deny commercial admission and route to authorized recovery. |

Validate the decrypted schema, scope and state independently of reference
matching. Consume only the selected record. Uncommitted future blobs, copied
state, and old authentic blobs do not grant capability. Retain the external
anchor across reboot and restoration. Simultaneous rollback of that anchor and
both local slots remains unresolved without an independently retained source.

## Runtime ownership

- Teacher can display commercial eligibility and diagnostics and preflight an
  operation. It cannot use that state to mint a local authorization, a
  Worker grant or a Service-side admission.
- Service is authoritative for protected command and presentation admission.
  Require current enrollment, session, local authorization and Worker
  eligibility in addition to any independently approved commercial decision.
  Bind every admitted operation and any queued authorization to the current
  grant generation and exact authenticated session. Revalidate before dispatch
  and at reconnect, revocation or expiry.
- Preserve Stop, retirement, rollback and cleanup after eligibility is lost.
  Reject new privileged work, discard expired queued admissions and retire
  licensed work according to the approved product policy. Expose distinct
  diagnostics for enrollment, time uncertainty, state recovery and license
  refusal, without logging grants, keys, plaintext state or student data.

Before enabling a production integration, qualify identity and key rotation,
revocation, reboot and crash boundaries, torn stage writes, missing/corrupt
state, competing writers, Service identity and cross-user DPAPI behavior.
Verify deny-by-default routing and real Stop/cleanup against the exact
candidate under the existing Windows qualification gates.
