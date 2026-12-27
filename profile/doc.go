// Package profile parses and validates OpenVPN TLS client profiles.
//
// Parse returns configuration for client.New without dialing or executing
// commands. File references require an explicitly authorized resolver.
//
// Strict profiles accept data-ciphers with the supported AEAD names, including
// explicit AES-192-GCM, but retain the default modern offer when omitted.
// Options.ClassicKM2 is a caller-owned opt-in that authorizes the legacy
// ncp-ciphers alias and data-ciphers-fallback for classic key-method-2
// AES-GCM endpoints. Profile text cannot enable classic mode, ChaCha20-Poly1305
// fallback, CBC ciphers or legacy framing, and classic mode conflicts with
// provider imports and fixed-AEAD directives.
//
// Static-challenge requires auth-user-pass and a caller-owned Challenge
// callback; auth-retry accepts none, interact or nointeract and defaults to
// none. CBC remains unsupported (see docs/B03_AES_CBC_ASSESSMENT.md).
// InspectWithOptions applies the same directive policy as Parse.
package profile
