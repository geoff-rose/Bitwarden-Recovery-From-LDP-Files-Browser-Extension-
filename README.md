# Bitwarden-Recovery-From-LDP-Files-Browser-Extension-
Recover Bitwarden/Vaultwarden browser-extension vault data from LevelDB .ldb cache files and export it as a Bitwarden-compatible CSV.
# Bitwarden/Vaultwarden `.ldb` CSV Recovery

`bw_ldb_recover_csv.py` recovers a Bitwarden/Vaultwarden browser-extension vault cache from one or more LevelDB `.ldb` files and writes a Bitwarden-compatible CSV.

Use it only on vault data you own or are explicitly authorized to recover.

## What It Handles

- Browser-extension LevelDB/SSTable `.ldb` files.
- Snappy-compressed SSTable blocks.
- Multiple `.ldb` files, for cases where one table contains unlock/KDF data and another contains vault records.
- PBKDF2-based Bitwarden accounts.
- CSV export only, to avoid writing bulky forensic JSON with extra secret material.

## Requirements

```bash
python3 -m pip install cryptography python-snappy
```

On Ubuntu/Debian, Snappy may also be installed with:

```bash
sudo apt install python3-snappy
```

## Usage

```bash
python3 bw_ldb_recover_csv.py 000055.ldb 000058.ldb --out recovered.csv
```

The script prompts for the master password. The password is not passed on the command line.

## Finding Browser Extension `.ldb` Files

The Bitwarden/Vaultwarden browser extension stores cached data under the browser profile's `Local Extension Settings` directory. The Chrome extension ID is usually:

```text
nngceckbapebfimnlniiiahkandclblb
```

### Windows Chrome

Replace `<user>` and the profile name/number with your own values:

```text
C:\Users\<user>\AppData\Local\Google\Chrome\User Data\Profile 5\Local Extension Settings\nngceckbapebfimnlniiiahkandclblb
```

Other common profile folders include `Default`, `Profile 1`, `Profile 2`, etc.

### macOS Chrome

Replace `<user>` and the profile name/number with your own values:

```text
/Users/<user>/Library/Application Support/Google/Chrome/Profile 5/Local Extension Settings/nngceckbapebfimnlniiiahkandclblb
```

Other common profile folders include `Default`, `Profile 1`, `Profile 2`, etc.

### Chromium-Based Browsers

For Brave, Edge, Vivaldi, Chromium, and other Chromium-based browsers, the path is similar, but the browser data directory name changes. Look for:

```text
<browser user data directory>/<profile>/Local Extension Settings/nngceckbapebfimnlniiiahkandclblb
```

Copy the `.ldb` files from that directory before running the recovery script. If possible, close the browser first so the cache files are not being modified while you copy them.

## Output Warning

The CSV contains plaintext usernames, passwords, URLs, notes, and TOTP seeds where present. Import it promptly, store it securely if you must keep it, and delete it when finished.

## Limitations

- Currently handles Bitwarden `EncString` type `2` and PBKDF2 KDF type `0`.
- Does not recover attachments, Sends, cards, identities, passkeys, or organization metadata into CSV.
- CSV import is intentionally lossy compared with a full Bitwarden JSON export.
