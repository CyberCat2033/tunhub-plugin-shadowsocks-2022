# Shadowsocks 2022

AEAD 2022 with optional UDP over TCP. TunHub links use ss2022. Enter 16-byte AES-128 keys manually.

- **Supported cores:** `concord`
- **Install URL:** `https://github.com/CyberCat2033/tunhub-plugin-shadowsocks-2022/releases/download/v1.1.0/bundle.json`
- **Deploy Page:** https://cybercat2033.github.io/tunhub-plugin-shadowsocks-2022/
- **Signing key ID:** `cybercat-studio-v1`
- **Signing key SHA-256:** `84bed439039a56788b08f022ef0fbfe8986df01c37ba0a8591776f74477cbaef`

## Key length note

ABI v1 supplies entropy alone to `keygen`, so the generator always creates a 32-byte Base64 PSK (suitable for `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`, and `2022-blake3-chacha8-poly1305`). For `2022-blake3-aes-128-gcm`, enter a 16-byte Base64 key manually.

## Local WASM build

```sh
clang --target=wasm32 -Oz -nostdlib -ffreestanding -Wall -Wextra -Werror \
  -Wl,--no-entry,--strip-all,--export=tunhub_abi_version,--export=tunhub_alloc,--export=tunhub_call,--export-memory,--max-memory=1048576 \
  hooks.c -o hooks.wasm
```

## CI signing secret

Set the repository secret `TUNHUB_PLUGIN_SIGNING_KEY` to the Ed25519 PEM private key (matching `cybercat-studio-v1`) so release tags sign `bundle.json` automatically. Without it, the release workflow publishes an unsigned bundle.
