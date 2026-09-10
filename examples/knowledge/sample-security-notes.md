# Sample security notes

This file is a public example knowledge source for DIG Document Knowledge MCP.

## Interface token validation

Before dispatching an IPC callback, verify the interface token carried by the
request. Reject the call when the token does not match the expected descriptor.
Do not trust caller-provided strings that only look similar to the official token.

## Path and input handling

Normalize and validate untrusted paths before they reach filesystem or command
APIs. Prefer allowlists over substring checks. Document the expected commit and
source location of any hardening change so later agents can audit the evidence.
