# Vendored dependencies

## jnet

- Path: `third_party/jnet`
- Commit: `3d9b01b48faa6d64884a3f3a390898dc924c4727` (short `3d9b01b`)
- Copied from the upstream snapshot with `git archive`; the directory contains
  no `.git` and must be treated as read-only.
- Do not edit files inside `third_party/jnet`.
- Do not run git operations inside it.
- Build options are set by the root `CMakeLists.txt`; tests, tools, netstack
  and fuzzers are disabled, warnings-as-errors is enabled.

Verified public API relevant to `junq`:

- `jnet_node_send_channel` / `jnet_node_channel_input`
- `jnet_node_map_snapshot` / `jnet_node_set_map_flags`
- `jnet_node_connect` / `jnet_node_listen` / `jnet_node_tick`
- `jnet_reactor_*`
- `jnet_identity_*` and `jnet_identity_file_*`

Payload limit: `JNET_SESSION_MAX_PAYLOAD = 65000`, channel header `6` bytes,
so a 4096-byte `junq` cell fits without fragmentation at the channel layer.
