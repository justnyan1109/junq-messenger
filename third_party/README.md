# Vendored dependencies

## jnet

- Path: `third_party/jnet`
- Upstream: <https://github.com/justnyan1109/jnet>
- Pinned commit: `3d9b01b48faa6d64884a3f3a390898dc924c4727`
- It is a **git submodule**, not a vendored copy. A recursive clone or
  `git submodule update --init --recursive` fetches it.
- Treat it as read-only: do not edit files inside `third_party/jnet` in this
  repository. Changes to jnet go to the jnet repository as a separate change.
- Build options are set by the root `CMakeLists.txt`; jnet tests, tools,
  netstack and fuzzers are disabled, warnings-as-errors is enabled.

Verified public API relevant to `junq`:

- `jnet_node_send_channel` / `jnet_node_channel_input`
- `jnet_node_map_snapshot` / `jnet_node_set_map_flags`
- `jnet_node_connect` / `jnet_node_listen` / `jnet_node_tick`
- `jnet_reactor_*`
- `jnet_identity_*` and `jnet_identity_file_*`

Payload limit: `JNET_SESSION_MAX_PAYLOAD = 65000`, channel header `6` bytes.
The PQ cell is 16 KiB, so it fits without channel-layer fragmentation.

## Build dependencies

- C17 compiler (GCC or Clang)
- CMake >= 3.21
- Ninja
- OpenSSL >= 3.5 with ML-DSA-65 and ML-KEM-768 enabled

The convenience scripts check for the jnet submodule and set the MSYS2 PATH
on Windows.
