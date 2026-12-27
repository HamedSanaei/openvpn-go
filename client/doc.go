// Package client defines the OpenVPN client configuration and lifecycle.
//
// Connect verifies the server identity and establishes the OpenVPN TLS
// control channel and derives data keys. ControlInfo exposes the
// authenticated negotiation. Run forwards IP packets to a caller-owned tunnel.
//
// Modern TLS-exporter negotiation is the default. Config.DataCiphers restricts
// the offer; an empty list preserves AES-256-GCM, AES-128-GCM and
// CHACHA20-POLY1305. AES-192-GCM is supported only when listed explicitly.
//
// Endpoint.ClassicKM2 is an explicit per-endpoint compatibility opt-in for
// verified TLS peers that do not support the data-key exporter (for example
// OpenVPN Community 2.4 and 2.5). It selects classic key-method-2 derivation
// for AES-GCM ciphers, requires DATA_V2 with a peer ID, rejects exporter push
// flags, and never retries or downgrades automatically. Its offer defaults to
// AES-256-GCM:AES-128-GCM, permits explicit AES-192-GCM, and never enables
// ChaCha20-Poly1305. Endpoint.DataCipherFallback is advertised as the classic
// key-method-2 cipher hint when configured and is selected only when an
// authorized classic peer pushes no cipher and the authenticated key-method-2
// cipher option matches. New rejects contradictory combinations before any
// dial.
//
// Authentication callbacks run only after successful TLS peer verification.
// Authentication.StaticChallenge (or profile static-challenge) requests a
// static SCRV1 response when fresh credentials have no valid session token.
// Authenticated AUTH_FAILED,CRV1 challenges are single-use, bounded and scoped
// to the authenticated peer. RetryPolicy.AuthRetry selects none (default
// terminal), interact or nointeract, with finite authentication retry and
// challenge budgets, bounded TEMP backoff/advance hints, and redacted errors.
// Authentication.WebAuth handles HTTPS WEB_AUTH and OPEN_URL handoffs; callback
// completion is not VPN authentication until the server confirms the session.
package client
