# IPC/RPC 组件：Native IPC implementation excerpt

Source URL:
https://raw.githubusercontent.com/openharmony/communication_ipc/06eb471c7f09841b97b7293fe0fed55f853be0a6/README_zh.md

Source revision: `06eb471c7f09841b97b7293fe0fed55f853be0a6`

Native-side IPC implementation requires a Stub derived from `IRemoteStub` to
implement `OnRemoteRequest`. The official native example reads an interface
token from the request and compares it with `GetDescriptor()` before switching
on the request code:

```cpp
if (data.ReadInterfaceToken() != GetDescriptor()) {
    return -1;
}
switch (code) {
    case TRANS_ID_PING_ABILITY:
        return 0;
    default:
        return IPCObjectStub::OnRemoteRequest(code, data, reply, option);
}
```

The corresponding proxy example writes the descriptor with
`dataParcel.WriteInterfaceToken(GetDescriptor())` before its request payload.

This extracted API evidence is retained for local auditing. The canonical,
complete document remains available at the source URL and revision above.
