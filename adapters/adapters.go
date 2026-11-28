// Package adapters holds the implementations of core's seams that make the
// interposed daemon the three pieces together: the enforcer (core), identity
// (aauth-go), and consent (human-gate). The consent gate is human-gate's
// coregate shim, used directly by the composition (see ../stack.go). Each
// satisfies a core seam, so the composition is typed and pluggable.
//
// # AAuth identity
//
// This package is the stack's one AAuth implementation of the engine's
// identity seam (github.com/interposed/engine/seam.IdentityResolver). Both
// daemons use it: interposed through core, interpose by importing this package
// directly. It depends only on the engine seam and aauth-go, so importing it
// does not pull in human-gate or any cgo FIDO2 code.
//
// Two resolvers:
//
//   - AgentRequestIdentity verifies an AAuth-signed HTTP request: the agent
//     token in Signature-Key and the RFC 9421 message signature made with that
//     token's key. The request travels in seam.Subject.Binding. Anchor decides
//     which keys are trusted and is consulted on every call, so a revocation
//     applies to the next request. The default anchor is self-signed (the key
//     the token carries). Label may add descriptive attributes after
//     verification and can never set Verified.
//   - AuthTokenIdentity (also named AAuthIdentity) verifies an AAuth auth token
//     (aa-auth+jwt) issued by a Person Server or Access Server, against a
//     pinned or discovered issuer key.
//
// Both fail closed: no credential, no binding, a bad signature, or a key the
// anchor refuses all resolve to an unverified principal, with AttrAuthError
// recording why. Verification sets AttrPresented, AttrJKT, AttrIss, AttrAnchor
// (AnchorSelfSigned or the configured anchor name) and AttrAuthError.
//
// A self-signed principal's ID is chosen by the key holder. Nothing should
// widen policy on a self-signed principal alone.
package adapters

// AAuthIdentity is the auth-token IdentityResolver under the name core/stack.go
// and the interposed daemon use. It is the same type as AuthTokenIdentity.
type AAuthIdentity = AuthTokenIdentity
