# Changelog

## 1.3.2

- Filter Joern source copy by `c` / `cpp` file suffixes.
- Default the shared worker Docker context to `auto`.
- Document `read_source_file` as exact path or suffix match; uniqueness is not
  required.

## 1.3.1

- Patch release on the 1.3.0 nine-tool surface. Wire protocol is unchanged.

## 1.3.0

- Add `read_source_file` and `discover_sinks`.
- Expand `get_call_graph` to true N-hop edges and return full function bodies
  from `read_symbol`.
- Allow `get_data_flow` to resolve method-level sources and sinks.

## 1.2.0

- Emit the shared observability envelope for every Code MCP result, including
  evidence/provenance correlation and explicit budget-exhaustion status.

## 1.1.0

- Add one networkless, digest-pinned Joern Server worker that imports a CPG once
  and serves many bounded MCP query processes.
- Add a validated shared-session descriptor, cross-process query lock, and
  explicit cross-platform graceful-stop command.
- Cache unchanged manifest/CPG validation to avoid rehashing large artifacts on
  every tool call.

## 1.0.1

- Exclude the frozen OpenAnt/code-graph pipeline from the release wheel.
- Split the active Git command runner from the legacy read-only indexing module.

## 1.0.0

- First stable release of the seven-tool Security Code MCP surface.
- Freeze error codes and security evidence schema major version 1.

