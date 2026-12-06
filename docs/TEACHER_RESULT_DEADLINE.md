# Bounded Teacher interaction completion

Based on the #812 candidate. Use one absolute budget for the initial reply
and any later terminal completion. The short admission deadline can still
cancel a request before it commits. Once committed, absence of confirmation
cannot mean either success or failure: retire the control route without
sending a fabricated terminal result, and drop the receiver. Existing
Service routing retires closed receivers and preserves exact request,
session and Worker identity matching. No protocol, permission, retry or
replay policy changes. A committed action is not rolled back by closing the
route.

Local evidence: macOS workspace tests 1,363 executions, rustfmt and
workspace Clippy passed. Windows ARM64 VM1 Service unit suite with
experimental-trusted-policy passed 122 tests, including both new deadline
tests. The separate existing retained-policy ACL smoke requires elevation;
it failed under the standard user and passed in an isolated elevated
temporary fixture, without installing a Service. Hosted exact-head Windows
and independent review, real installed Service/Worker and physical recovery
remain separate gates.
