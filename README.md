# CredSeeker

CredSeeker is a credential-recovery tool for Windows. It extracts passwords and authentication information stored locally by web browsers and email clients, for password recovery and authorized security testing.

## Legal Disclaimer

This tool is intended solely for educational purposes, security testing, and recovering your own passwords. Running it against systems or accounts you do not own, without explicit permission, is illegal. You are solely responsible for how you use this software.

## Features

CredSeeker recovers credentials from the following sources:

- **Web browsers**
  - Google Chrome
  - Microsoft Edge (Chromium-based)
  - Mozilla Firefox
- **Email clients**
  - Mozilla Thunderbird

## Tested Versions

| Application     | Version | Status               |
|-----------------|---------|----------------------|
| Firefox         | 162     | Tested               |
| Thunderbird     | 162     | Tested               |
| Chrome          | 159     | Tested               |
| Edge (Chromium) | 159     | Tested               |

## Requirements

- Windows 10 or 11
- Python 3.8+
- Administrator rights (required for DPAPI access and LSASS impersonation)
- Python dependencies:
  - `pywin32`
  - `PythonForWindows` (LSASS impersonation)
  - `pycryptodome`
  - `pyasn1`

## Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/CobblePot59/CredSeeker.git
   cd CredSeeker
   ```
2. Install the dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

Run from an elevated (Administrator) terminal:

```bash
python main.py
```

![CredSeeker.png](.github/pictures/CredSeeker.png)

## Technical Details

### Decryption Methods

- **Chrome / Edge**
  - **Modern storage (`v20`, App-Bound Encryption, Chrome/Edge ≥ ~127)**
    - The key is read from `Local State` → `os_crypt.app_bound_encrypted_key` (base64, `APPB` prefix).
    - Two DPAPI layers are peeled: the SYSTEM layer (via LSASS token impersonation), then the user layer.
    - The result is a blob structured as `header_len | header | content_len | content`, where `header` carries the browser's install-path validation data.
    - **Chrome** — the `content` begins with a `flag` byte that selects the key derivation:
      - `flag 1`: AES-256-GCM with a hard-coded key.
      - `flag 2`: ChaCha20-Poly1305 with a hard-coded key.
      - `flag 3`: CNG key `Google Chromekey1` plus a fixed XOR constant, then AES-256-GCM (Chrome `< 157`).
      - `flag 4`: CNG key `Google Chromekey2` plus a fixed XOR constant, then AES-256-GCM (Chrome `≥ 157`).
    - **Edge** — simpler: the 32-byte `content` is the AES-256 master key directly (no flag, CNG, or XOR).
    - The password value is `v20` + nonce (12) + ciphertext + tag (16), decrypted with AES-256-GCM.
  - **Legacy storage (`v10`)**
    - The key is read from `Local State` → `os_crypt.encrypted_key` (base64, `DPAPI` prefix) and unprotected with user DPAPI.
    - The password value is `v10` + nonce (12) + ciphertext + tag (16), decrypted with AES-256-GCM, or with direct DPAPI for very old entries.

- **Firefox**
  - **Modern storage (`logins.db`)**
    - Reads both `loginsL` and `loginsM`, deduplicated by `guid`.
    - Decrypts the `secFields` JWE with AES-256-GCM.
    - The key is extracted from `key4.db` using `CKA_ID A5005A`.
  - **Legacy storage**
    - Uses `logins.json`, falling back to `signons.sqlite`.
    - Decrypted through NSS (`PK11SDR_Decrypt`).

- **Thunderbird**
  - Legacy NSS path only (`logins.json`, then `signons.sqlite`).
  - Email-related entries only (`smtp`, `pop`, `imap`, `mail`, `@`).

## Known Limitations

- Requires Administrator rights.
- Windows only.
- Cannot decrypt Firefox profiles protected by a master password.
- Modern OAuth2 tokens may not be recoverable.

## Resources

- [DPAPI documentation](https://docs.microsoft.com/en-us/windows/win32/api/dpapi/)
- [Chrome password storage](https://chromium.googlesource.com/chromium/src/+/main/components/os_crypt/)
- [Firefox password storage](https://firefox-source-docs.mozilla.org/security/nss/index.html)
