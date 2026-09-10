# Native IPC request identity rule

For a native OpenHarmony IPC stub, a handler must read the incoming interface
descriptor and compare it with the descriptor implemented by that stub before
dispatching any recognized request code. A check performed only after a handler
has already consumed or acted on request data is not an effective request gate.

The sending proxy is expected to write its interface descriptor, but a receiving
stub must enforce the comparison itself because a receiver cannot trust an
arbitrary caller to use a project-provided proxy implementation.

Evidence to seek in a code review:

1. The request entry point reads the incoming interface token.
2. The value is compared with the local descriptor.
3. A mismatch returns before any protected dispatch branch.
4. Every recognized branch is dominated by the same gate, including delegated
   dispatch paths.

Source: OpenHarmony `communication_ipc` native IPC documentation, revision
`06eb471c7f09841b97b7293fe0fed55f853be0a6`, section “Native IPC
implementation steps”.
