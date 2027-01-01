#!/usr/bin/env python3
"""Package a standalone TunHub protocol pack as a v2 bundle and Pages site.

Python 3.8+ stdlib only. Signed mode invokes OpenSSL directly so the private
key never enters Python memory.
"""
import argparse
import base64
import hashlib
import html
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from urllib.parse import unquote, urlsplit

_ID_RE = re.compile(r'^[a-z0-9][a-z0-9-]{1,47}$')
_TAG_RE = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_.+-]*$')
_KEY_ID_RE = re.compile(r'^[A-Za-z0-9_.-]{1,128}$')
_VER_RE = re.compile(
    r'^(0|[1-9][0-9]{0,17})\.(0|[1-9][0-9]{0,17})\.(0|[1-9][0-9]{0,17})'
    r'(?:-[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?'
    r'(?:\+[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?$'
)
_REPO_RE = re.compile(
    r'^https://(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+'
    r'[a-zA-Z]{2,63}/[^\s\\?#<>@\x00-\x1f\x7f]+$'
)
_LINE_RE = re.compile(r'^(?=.*\S)[^<>\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]+$')
_ED25519_SPKI_PREFIX = bytes.fromhex('302a300506032b6570032100')
_ALLOWED_HOOKS = {'keygen', 'build_uri', 'parse_uri', 'transform_fields'}
_ALLOWED_CORES = {'mihomo', 'concord'}
_MAX_JSON = 262144
_MAX_WASM = 524288
_MAX_BUNDLE = 65536


def canonical(obj):
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(',', ':')
    ).encode('utf-8')


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _unique_pairs(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate JSON key')
    return result


def _is_release_url(url):
    if (
        not url.startswith('https://')
        or len(url) > 4096
        or not url.isascii()
        or re.search(r'[?#\\\s\x00-\x1f\x7f]|%(?:2f|5c|25)|%(?![0-9a-f]{2})', url, re.I)
    ):
        return False
    uri = urlsplit(url)
    host = uri.hostname or ''
    if (
        len(host) > 253
        or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', host)
        or host.endswith(('.local', '.localhost', '.internal', '.lan', '.home.arpa'))
        or uri.netloc.lower() not in (host, host + ':443')
    ):
        return False
    path = unquote(uri.path, errors='strict')
    parts = path.split('/')[1:]
    if (
        any(s in ('', '.', '..') for s in parts)
        or re.search(r'[\\\s#\x00-\x1f\x7f-\x9f]', path)
        or re.search(
            r'/(?:refs/heads|blob|tree|latest|raw/(?:main|master|develop|dev|head))(?:/|$)',
            path,
            re.I,
        )
    ):
        return False
    if host == 'github.com':
        return (
            len(parts) == 6
            and parts[2:4] == ['releases', 'download']
            and bool(_TAG_RE.fullmatch(parts[4]))
        )
    raw = host == 'raw.githubusercontent.com'
    for i in ([2] if raw and len(parts) >= 4 else [] if raw else range(len(parts) - 1)):
        seg = parts[i]
        if i + 3 < len(parts) and (
            parts[i : i + 2] == ['refs', 'tags']
            or (not raw and parts[i : i + 2] == ['releases', 'download'])
        ):
            return bool(_TAG_RE.fullmatch(parts[i + 2]))
        if re.fullmatch(r'[0-9a-fA-F]{40}', seg) or _VER_RE.fullmatch(
            seg[1:] if seg.startswith('v') else seg
        ):
            return True
    return False


def _validate_text(value, field):
    if not isinstance(value, dict) or set(value.keys()) != {'en', 'ru'}:
        raise ValueError(f'{field} must contain en and ru')
    for lang in ('en', 'ru'):
        s = value[lang]
        if not isinstance(s, str) or len(s) > 280 or not _LINE_RE.match(s):
            raise ValueError(f'invalid {field}.{lang}')


def _validate_driver(driver):
    if driver.get('format') != 'tunhub-protocol-driver' or driver.get('schemaVersion') != 1:
        raise ValueError('invalid driver format or schemaVersion')
    for key in ('id', 'version', 'name', 'description', 'supportedCores'):
        if key not in driver:
            raise ValueError(f'missing driver field: {key}')
    if not isinstance(driver['id'], str) or not _ID_RE.match(driver['id']):
        raise ValueError('invalid driver id')
    if not isinstance(driver['version'], str) or len(driver['version']) > 64 or not _VER_RE.match(driver['version']):
        raise ValueError('invalid driver version')
    _validate_text(driver['name'], 'name')
    _validate_text(driver['description'], 'description')
    cores = driver['supportedCores']
    if (
        not isinstance(cores, list)
        or not 1 <= len(cores) <= 2
        or len(set(cores)) != len(cores)
        or not set(cores).issubset(_ALLOWED_CORES)
    ):
        raise ValueError('invalid supportedCores')
    if 'wasm' in driver:
        wasm = driver['wasm']
        if not isinstance(wasm, dict) or wasm.get('abiVersion') != 1:
            raise ValueError('invalid driver wasm block')
        hooks = wasm.get('hooks')
        if (
            not isinstance(hooks, list)
            or not 1 <= len(hooks) <= 4
            or len(set(hooks)) != len(hooks)
            or not set(hooks).issubset(_ALLOWED_HOOKS)
        ):
            raise ValueError('invalid driver wasm.hooks')


def sign_ed25519(payload, key_path, key_id):
    if not _KEY_ID_RE.match(key_id):
        raise ValueError('invalid key ID')

    def openssl(*args):
        return subprocess.run(
            ['openssl', *args],
            timeout=15,
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ).stdout

    public_der = openssl('pkey', '-in', str(key_path), '-pubout', '-outform', 'DER')
    if len(public_der) != 44 or not public_der.startswith(_ED25519_SPKI_PREFIX):
        raise ValueError('expected an Ed25519 private key')
    raw_pub = public_der[12:]
    fingerprint = hashlib.sha256(raw_pub).hexdigest()
    with tempfile.TemporaryDirectory() as tmp:
        msg = Path(tmp) / 'message'
        msg.write_bytes(b'tunhub-plugin-v2\0' + payload)
        sig = openssl('pkeyutl', '-sign', '-rawin', '-inkey', str(key_path), '-in', str(msg))
    if len(sig) != 64:
        raise ValueError('unexpected Ed25519 signature length')
    entry = {
        'keyId': key_id,
        'alg': 'ed25519',
        'pubKey': b64url(raw_pub),
        'sig': b64url(sig),
    }
    return entry, fingerprint


def _derive_repo_url(base_url, explicit_repo):
    if explicit_repo:
        return explicit_repo
    uri = urlsplit(base_url)
    parts = uri.path.strip('/').split('/')
    if uri.hostname == 'github.com' and len(parts) >= 4 and parts[2:4] == ['releases', 'download']:
        return f'https://github.com/{parts[0]}/{parts[1]}'
    return ''


def _js_json(value):
    return json.dumps(value, ensure_ascii=False).replace('</', '<\\/')


def _render_pages_html(meta):
    esc = html.escape
    name_en = esc(meta['name']['en'], quote=True)
    desc_en = esc(meta['description']['en'], quote=True)
    version = esc(meta['version'], quote=True)
    install_url = esc(meta['installUrl'], quote=True)
    repo_url = esc(meta['repositoryUrl'], quote=True) if meta['repositoryUrl'] else ''
    cores_html = ''.join(
        f'<span class="chip">{esc(c)}</span>' for c in meta['supportedCores']
    )
    hooks_html = ''.join(
        f'<span class="chip chip-muted">{esc(h)}</span>' for h in meta['wasmHooks']
    )
    if meta['signed']:
        sig_html = (
            f'<div class="sig ok"><strong data-i18n="signed">Signed (Ed25519)</strong>'
            f'<div class="mono small">{esc(meta["signingKeyId"])}</div>'
            f'<div class="mono small muted">{esc(meta["signingKeyFingerprint"])}</div></div>'
        )
    else:
        sig_html = '<div class="sig warn"><strong data-i18n="unsigned">Unsigned build</strong></div>'

    rows = []
    for kind, info in meta['artifacts'].items():
        fname = info['url'].rsplit('/', 1)[-1]
        rows.append(
            '<tr>'
            f'<td class="mono">{esc(fname)}</td>'
            f'<td>{esc(kind)}</td>'
            f'<td>{info["size"]} B</td>'
            f'<td class="mono small break">{esc(info["sha256"])}</td>'
            '</tr>'
        )
    artifacts_rows = ''.join(rows)
    repo_link = (
        f'<a class="btn secondary" href="{repo_url}" target="_blank" rel="noopener noreferrer" data-i18n="repo">GitHub</a>'
        if repo_url
        else ''
    )

    return f'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{name_en} v{version} — TunHub Plugin</title>
<style>
:root {{
  color-scheme: light dark;
  --bg: #f6f7fb; --surface: #ffffff; --surface-2: #edf0f7;
  --fg: #141824; --muted: #5b6478; --border: #d7dceb;
  --accent: #3b63d9; --accent-fg: #ffffff;
  --ok-bg: #e7f6ec; --ok-fg: #136c34;
  --warn-bg: #fff3dd; --warn-fg: #8a5600;
}}
@media (prefers-color-scheme: dark) {{
  :root:not([data-theme="light"]) {{
    --bg: #0f1219; --surface: #171b24; --surface-2: #202634;
    --fg: #e8ecf5; --muted: #98a2b8; --border: #2a3244;
    --accent: #7da0ff; --accent-fg: #0b1020;
    --ok-bg: #132a1c; --ok-fg: #7be09f;
    --warn-bg: #2e2412; --warn-fg: #f4c66a;
  }}
}}
:root[data-theme="dark"] {{
  --bg: #0f1219; --surface: #171b24; --surface-2: #202634;
  --fg: #e8ecf5; --muted: #98a2b8; --border: #2a3244;
  --accent: #7da0ff; --accent-fg: #0b1020;
  --ok-bg: #132a1c; --ok-fg: #7be09f;
  --warn-bg: #2e2412; --warn-fg: #f4c66a;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0; font: 15px/1.5 system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  background: var(--bg); color: var(--fg); padding: 28px 16px 48px;
}}
main {{
  max-width: 760px; margin: 0 auto; background: var(--surface);
  border: 1px solid var(--border); border-radius: 18px; padding: 24px;
  box-shadow: 0 12px 32px rgba(0, 0, 0, 0.08);
}}
header {{ display: flex; justify-content: space-between; align-items: start; gap: 12px; flex-wrap: wrap; }}
h1 {{ margin: 0; font-size: 24px; letter-spacing: -0.02em; }}
.sub {{ color: var(--muted); font-size: 13px; margin-top: 2px; }}
.controls {{ display: flex; gap: 8px; }}
button, a.btn {{
  font: inherit; font-size: 13px; font-weight: 600; cursor: pointer;
  border-radius: 10px; padding: 7px 12px; border: 1px solid var(--border);
  background: var(--surface-2); color: var(--fg); text-decoration: none;
  transition: opacity .15s ease, transform .1s ease;
}}
button:hover, a.btn:hover {{ opacity: .9; }}
button:focus-visible, a.btn:focus-visible, input:focus-visible {{
  outline: 2px solid var(--accent); outline-offset: 2px;
}}
.btn-primary {{ background: var(--accent); color: var(--accent-fg); border-color: transparent; }}
p.desc {{ margin: 16px 0; color: var(--fg); }}
.chips {{ display: flex; flex-wrap: wrap; gap: 6px; margin: 10px 0 18px; }}
.chip {{
  font-size: 12px; font-weight: 600; padding: 3px 10px; border-radius: 999px;
  background: var(--surface-2); border: 1px solid var(--border);
}}
.chip-muted {{ color: var(--muted); font-weight: 500; }}
label {{ display: block; font-size: 12px; font-weight: 600; color: var(--muted); margin-bottom: 6px; }}
.copy-row {{ display: flex; gap: 8px; flex-wrap: wrap; }}
.copy-row input {{
  flex: 1 1 320px; min-width: 0; padding: 10px 12px; border-radius: 10px;
  border: 1px solid var(--border); background: var(--surface-2); color: var(--fg);
  font: 13px ui-monospace, SFMono-Regular, Menlo, monospace;
}}
.sig {{ margin: 18px 0; padding: 12px 14px; border-radius: 12px; font-size: 13px; }}
.sig.ok {{ background: var(--ok-bg); color: var(--ok-fg); }}
.sig.warn {{ background: var(--warn-bg); color: var(--warn-fg); }}
.mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
.small {{ font-size: 12px; }}
.muted {{ opacity: .82; }}
.break {{ word-break: break-all; }}
h2 {{ font-size: 14px; margin: 20px 0 8px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
th, td {{ text-align: left; padding: 8px 6px; border-bottom: 1px solid var(--border); vertical-align: top; }}
th {{ color: var(--muted); font-weight: 600; }}
footer {{ margin-top: 20px; display: flex; gap: 8px; flex-wrap: wrap; align-items: center; justify-content: space-between; }}
</style>
</head>
<body>
<main>
  <header>
    <div>
      <h1 id="title">{name_en}</h1>
      <div class="sub mono">protocol_pack · v{version} · seq {meta['releaseSeq']}</div>
    </div>
    <div class="controls">
      <button type="button" id="langBtn" aria-label="Switch language">RU</button>
      <button type="button" id="themeBtn" aria-label="Switch theme">Theme</button>
    </div>
  </header>
  <p class="desc" id="desc">{desc_en}</p>
  <div class="chips">{cores_html}{hooks_html}</div>
  <label for="bundleUrl" data-i18n="installLabel">Immutable TunHub install URL</label>
  <div class="copy-row">
    <input id="bundleUrl" type="text" readonly value="{install_url}" aria-label="Install bundle URL">
    <button type="button" id="copyBtn" class="btn-primary" data-i18n="copy">Copy URL</button>
  </div>
  {sig_html}
  <h2 data-i18n="artifacts">Artifacts</h2>
  <table>
    <thead><tr><th data-i18n="file">File</th><th data-i18n="kind">Kind</th><th data-i18n="size">Size</th><th>SHA-256</th></tr></thead>
    <tbody>{artifacts_rows}</tbody>
  </table>
  <footer>
    <span class="sub mono">{esc(meta['id'])}</span>
    <div class="controls">
      <a class="btn secondary" href="index.json" target="_blank" rel="noopener noreferrer">index.json</a>
      {repo_link}
    </div>
  </footer>
</main>
<script>
const META = {_js_json({'name': meta['name'], 'description': meta['description']})};
const I18N = {{
  en: {{
    installLabel: 'Immutable TunHub install URL', copy: 'Copy URL', copied: 'Copied',
    signed: 'Signed (Ed25519)', unsigned: 'Unsigned build', artifacts: 'Artifacts',
    file: 'File', kind: 'Kind', size: 'Size', repo: 'GitHub', switchLang: 'RU'
  }},
  ru: {{
    installLabel: 'Неизменяемый URL установки для TunHub', copy: 'Копировать', copied: 'Скопировано',
    signed: 'Подписано (Ed25519)', unsigned: 'Без подписи', artifacts: 'Артефакты',
    file: 'Файл', kind: 'Тип', size: 'Размер', repo: 'GitHub', switchLang: 'EN'
  }}
}};
let lang = 'en';
function applyLang(next) {{
  lang = next;
  document.documentElement.lang = lang;
  document.getElementById('title').textContent = META.name[lang];
  document.getElementById('desc').textContent = META.description[lang];
  document.getElementById('langBtn').textContent = I18N[lang].switchLang;
  document.querySelectorAll('[data-i18n]').forEach(el => {{
    const k = el.getAttribute('data-i18n');
    if (I18N[lang][k]) el.textContent = I18N[lang][k];
  }});
}}
document.getElementById('langBtn').addEventListener('click', () => applyLang(lang === 'en' ? 'ru' : 'en'));
document.getElementById('themeBtn').addEventListener('click', () => {{
  const root = document.documentElement;
  const dark = root.dataset.theme ? root.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  root.dataset.theme = dark ? 'light' : 'dark';
}});
document.getElementById('copyBtn').addEventListener('click', async (e) => {{
  const input = document.getElementById('bundleUrl');
  try {{
    await navigator.clipboard.writeText(input.value);
  }} catch (_) {{
    input.select();
    document.execCommand('copy');
  }}
  e.target.textContent = I18N[lang].copied;
  setTimeout(() => {{ e.target.textContent = I18N[lang].copy; }}, 1400);
}});
</script>
</body>
</html>
'''


def package_release(src_dir, out_dir, base_url, sequence, key=None, key_id='cybercat-studio-v1', repository=None):
    base_url = base_url.rstrip('/')
    if not isinstance(sequence, int) or sequence < 1:
        raise ValueError('expected a positive --sequence')
    if repository is not None:
        if not 12 <= len(repository) <= 512 or not _REPO_RE.match(repository):
            raise ValueError('invalid --repository URL')

    out_dir.mkdir(parents=True, exist_ok=True)
    pages_dir = out_dir / 'pages'
    pages_dir.mkdir(parents=True, exist_ok=True)

    driver_bytes = (src_dir / 'driver.json').read_bytes()
    if not 0 < len(driver_bytes) <= _MAX_JSON:
        raise ValueError('invalid driver.json size')
    driver = json.loads(driver_bytes.decode('utf-8'), object_pairs_hook=_unique_pairs)
    _validate_driver(driver)

    artifacts = {}
    checksums = []

    def add_artifact(kind, filename, data):
        url = f'{base_url}/{filename}'
        if not _is_release_url(url):
            raise ValueError(f'expected a versioned HTTPS release URL, got: {url}')
        digest = hashlib.sha256(data).hexdigest()
        artifacts[kind] = {'url': url, 'sha256': digest, 'size': len(data)}
        checksums.append((filename, digest))

    add_artifact('json', 'driver.json', driver_bytes)
    shutil.copyfile(src_dir / 'driver.json', out_dir / 'driver.json')

    payload_fields = {
        'id': driver['id'],
        'pluginKind': 'protocol_pack',
        'version': driver['version'],
        'releaseSeq': sequence,
        'name': driver['name'],
        'description': driver['description'],
        'capabilities': [],
        'scopes': [],
        'artifacts': artifacts,
    }
    if repository is not None:
        payload_fields['repository'] = repository

    wasm_hooks = []
    if 'wasm' in driver:
        wasm_bytes = (src_dir / 'hooks.wasm').read_bytes()
        if not 0 < len(wasm_bytes) <= _MAX_WASM:
            raise ValueError('invalid hooks.wasm size')
        if not wasm_bytes.startswith(b'\0asm\1\0\0\0'):
            raise ValueError('invalid hooks.wasm magic header')
        add_artifact('wasm', 'hooks.wasm', wasm_bytes)
        shutil.copyfile(src_dir / 'hooks.wasm', out_dir / 'hooks.wasm')
        wasm_hooks = list(driver['wasm']['hooks'])
        payload_fields['wasmHooks'] = wasm_hooks

    payload_bytes = canonical(payload_fields)
    envelope = {
        'format': 'tunhub-plugin-bundle',
        'schemaVersion': 2,
        'payload': b64url(payload_bytes),
    }

    fingerprint = None
    if key is not None:
        sig_entry, fingerprint = sign_ed25519(payload_bytes, key, key_id)
        envelope['signatures'] = [sig_entry]

    bundle_bytes = canonical(envelope) + b'\n'
    if len(bundle_bytes) > _MAX_BUNDLE:
        raise ValueError('oversized bundle.json')
    (out_dir / 'bundle.json').write_bytes(bundle_bytes)
    checksums.append(('bundle.json', hashlib.sha256(bundle_bytes).hexdigest()))
    checksums.sort(key=lambda pair: pair[0])
    (out_dir / 'SHA256SUMS').write_text(
        ''.join(f'{digest}  {name}\n' for name, digest in checksums), encoding='utf-8'
    )

    meta = {
        'id': driver['id'],
        'pluginKind': 'protocol_pack',
        'version': driver['version'],
        'releaseSeq': sequence,
        'name': driver['name'],
        'description': driver['description'],
        'supportedCores': driver['supportedCores'],
        'wasmHooks': wasm_hooks,
        'signed': key is not None,
        'signingKeyId': key_id if key is not None else None,
        'signingKeyFingerprint': fingerprint,
        'installUrl': f'{base_url}/bundle.json',
        'repositoryUrl': _derive_repo_url(base_url, repository),
        'artifacts': artifacts,
    }
    (pages_dir / 'index.json').write_text(
        json.dumps(meta, indent=2, ensure_ascii=False) + '\n', encoding='utf-8'
    )
    (pages_dir / 'index.html').write_text(_render_pages_html(meta), encoding='utf-8')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--src', type=Path, default=Path(__file__).resolve().parents[1],
        help='directory containing driver.json and hooks.wasm (default: repo root)',
    )
    parser.add_argument('--out', type=Path, required=True, help='output directory')
    parser.add_argument('--url', required=True, help='versioned HTTPS release directory URL')
    parser.add_argument('--sequence', type=int, default=1, help='monotonic releaseSeq (>= 1)')
    parser.add_argument('--repository', help='optional HTTPS repository URL to embed in payload')
    parser.add_argument('--key-id', default='cybercat-studio-v1', help='Ed25519 key identifier')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--key', type=Path, help='external Ed25519 PEM private key path')
    mode.add_argument('--unsigned', action='store_true', help='emit an unsigned v2 bundle')
    args = parser.parse_args()
    package_release(
        args.src,
        args.out,
        args.url,
        args.sequence,
        key=args.key,
        key_id=args.key_id,
        repository=args.repository,
    )


if __name__ == '__main__':
    main()
