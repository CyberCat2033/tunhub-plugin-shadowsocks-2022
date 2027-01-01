# Shadowsocks 2022

AEAD 2022 с поддержкой UDP поверх TCP. Ссылки TunHub используют ss2022. Ключ AES-128 на 16 байт вводится вручную.

- **Поддерживаемые ядра:** `concord`
- **URL установки:** `https://github.com/CyberCat2033/tunhub-plugin-shadowsocks-2022/releases/download/v1.1.0/bundle.json`
- **Страница установки:** https://cybercat2033.github.io/tunhub-plugin-shadowsocks-2022/
- **ID ключа подписи:** `cybercat-studio-v1`
- **SHA-256 ключа подписи:** `84bed439039a56788b08f022ef0fbfe8986df01c37ba0a8591776f74477cbaef`

## Длина ключа

ABI v1 передаёт в `keygen` только энтропию, поэтому генератор всегда создаёт 32-байтный PSK в Base64 (подходит для `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305` и `2022-blake3-chacha8-poly1305`). Для `2022-blake3-aes-128-gcm` введите 16-байтный ключ в Base64 вручную.

## Локальная сборка WASM

```sh
clang --target=wasm32 -Oz -nostdlib -ffreestanding -Wall -Wextra -Werror \
  -Wl,--no-entry,--strip-all,--export=tunhub_abi_version,--export=tunhub_alloc,--export=tunhub_call,--export-memory,--max-memory=1048576 \
  hooks.c -o hooks.wasm
```

## Секрет подписи для CI

Добавьте секрет репозитория `TUNHUB_PLUGIN_SIGNING_KEY` с приватным ключом Ed25519 в формате PEM (соответствующим `cybercat-studio-v1`), чтобы релизы подписывали `bundle.json` автоматически. Без него workflow опубликует неподписанный бандл.
