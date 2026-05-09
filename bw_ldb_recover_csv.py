#!/usr/bin/env python3
"""
Recover Bitwarden/Vaultwarden browser-extension cache data from LevelDB .ldb files
and export a Bitwarden-compatible CSV.

Use only on vault data you own or are explicitly authorized to recover.
The output CSV contains plaintext secrets. Protect it, import it, then delete it.
"""

import argparse
import base64
import csv
import getpass
import hashlib
import hmac
import json
import re
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


LEVELDB_MAGIC = 0xDB4775248B80FB57
WRAPPER = b'{"__json__"'


def read_varint(buf: bytes, pos: int):
    result = 0
    shift = 0
    while pos < len(buf) and shift <= 63:
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if byte < 128:
            return result, pos
        shift += 7
    raise ValueError("bad varint")


def read_block_handle(buf: bytes, pos: int):
    offset, pos = read_varint(buf, pos)
    size, pos = read_varint(buf, pos)
    return (offset, size), pos


def decode_block(block: bytes):
    if len(block) < 4:
        return
    restart_count = int.from_bytes(block[-4:], "little")
    restart_offset = len(block) - 4 - (restart_count * 4)
    if restart_offset < 0:
        return

    data = block[:restart_offset]
    pos = 0
    last_key = b""
    while pos < len(data):
        try:
            shared, pos = read_varint(data, pos)
            non_shared, pos = read_varint(data, pos)
            value_len, pos = read_varint(data, pos)
        except ValueError:
            return

        if pos + non_shared + value_len > len(data):
            return

        key = last_key[:shared] + data[pos : pos + non_shared]
        pos += non_shared
        value = data[pos : pos + value_len]
        pos += value_len
        last_key = key
        yield key, value


def read_raw_block(file_bytes: bytes, handle):
    offset, size = handle
    trailer_pos = offset + size
    if trailer_pos + 5 > len(file_bytes):
        raise ValueError("block handle points outside file")

    raw = file_bytes[offset:trailer_pos]
    compression = file_bytes[trailer_pos]
    if compression == 0:
        return raw
    if compression == 1:
        try:
            import snappy
        except ImportError as exc:
            raise SystemExit(
                "This .ldb uses Snappy compression. Install python-snappy "
                "(for example: apt install python3-snappy) and rerun."
            ) from exc
        return snappy.decompress(raw)
    raise ValueError(f"unsupported LevelDB block compression type {compression}")


def iter_sstable_pairs(path: Path):
    file_bytes = path.read_bytes()
    if len(file_bytes) < 48 or int.from_bytes(file_bytes[-8:], "little") != LEVELDB_MAGIC:
        return

    footer = file_bytes[-48:-8]
    (_meta_handle, pos) = read_block_handle(footer, 0)
    index_handle, _ = read_block_handle(footer, pos)
    index_block = read_raw_block(file_bytes, index_handle)

    for _index_key, handle_value in decode_block(index_block) or []:
        try:
            data_handle, _ = read_block_handle(handle_value, 0)
            data_block = read_raw_block(file_bytes, data_handle)
        except Exception:
            continue
        yield from decode_block(data_block) or []


def iter_wrapped_json_bytes(raw: bytes):
    decoder = json.JSONDecoder()
    start = 0
    while True:
        pos = raw.find(WRAPPER, start)
        if pos == -1:
            return
        text = raw[pos : pos + 2_000_000].decode("utf-8", "ignore")
        try:
            obj, _ = decoder.raw_decode(text)
            if isinstance(obj, dict) and obj.get("__json__") is True and "value" in obj:
                key_hint = raw[max(0, pos - 180) : pos].decode("utf-8", "ignore")
                yield key_hint, obj["value"]
        except json.JSONDecodeError:
            pass
        start = pos + 1


def load_cache_records(path: Path):
    raw = path.read_bytes()
    records = []

    try:
        for key, value_bytes in iter_sstable_pairs(path):
            try:
                obj = json.loads(value_bytes.decode("utf-8"))
            except Exception:
                continue
            if isinstance(obj, dict) and obj.get("__json__") is True and "value" in obj:
                records.append((key.decode("utf-8", "ignore"), obj["value"]))
    except Exception:
        records = []

    if not records:
        records = list(iter_wrapped_json_bytes(raw))
    return records, raw


def decode_nested_json(value):
    while isinstance(value, str):
        stripped = value.strip()
        if not stripped or stripped[0] not in '"[{tfn-0123456789':
            return value
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            return value
        if parsed == value:
            return value
        value = parsed
    return value


def recover_unlock_from_raw(raw: bytes):
    pos = raw.find(b"masterPasswordUnlock")
    if pos == -1:
        return None
    window = raw[pos : pos + 1200].decode("utf-8", "ignore")
    salt_match = re.search(r'\\"salt\\":\\"([^"]+)\\"', window)
    key_match = re.search(
        r"(2\.[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+)",
        window,
    )
    if not salt_match or not key_match:
        return None
    return {"salt": salt_match.group(1), "wrapped_user_key": key_match.group(1)}


def hkdf_expand_sha256(prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    prev = b""
    counter = 1
    while len(out) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        out += prev
        counter += 1
    return out[:length]


def hkdf_sha256(ikm: bytes, info: bytes, length: int, salt: bytes = b"") -> bytes:
    if not salt:
        salt = b"\x00" * hashlib.sha256().digest_size
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hkdf_expand_sha256(prk, info, length)


def stretch_key(key: bytes, mode: str = "expand") -> bytes:
    if mode == "expand":
        return hkdf_expand_sha256(key, b"enc", 32) + hkdf_expand_sha256(key, b"mac", 32)
    if mode == "extract_expand":
        return hkdf_sha256(key, b"enc", 32) + hkdf_sha256(key, b"mac", 32)
    raise ValueError(f"unknown stretch mode {mode}")


def pkcs7_unpad(data: bytes) -> bytes:
    if not data:
        raise ValueError("empty plaintext")
    pad = data[-1]
    if pad < 1 or pad > 16 or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("invalid PKCS#7 padding")
    return data[:-pad]


def decrypt_enc_string(enc_string: str, key: bytes) -> bytes:
    enc_type, payload = enc_string.split(".", 1)
    if enc_type != "2":
        raise ValueError(f"unsupported EncString type {enc_type}")

    iv_b64, ct_b64, mac_b64 = payload.split("|")
    iv = base64.b64decode(iv_b64)
    ciphertext = base64.b64decode(ct_b64)
    mac = base64.b64decode(mac_b64)

    enc_key, mac_key = key[:32], key[32:64]
    expected = hmac.new(mac_key, iv + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected):
        raise ValueError("HMAC verification failed")

    decryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
    return pkcs7_unpad(decryptor.update(ciphertext) + decryptor.finalize())


def maybe_json(data: bytes):
    text = data.decode("utf-8")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return text


def decrypt_value(value, key: bytes):
    value = decode_nested_json(value)
    if isinstance(value, str) and value.startswith("2."):
        return decrypt_value(maybe_json(decrypt_enc_string(value, key)), key)
    if isinstance(value, list):
        return [decrypt_value(item, key) for item in value]
    if isinstance(value, dict):
        return {field: decrypt_value(item, key) for field, item in value.items()}
    return value


def unwrap_user_key(password: str, salt: str, iterations: int, wrapped_user_key: str):
    salt_candidates = []
    for candidate in (salt, salt.lower(), salt.strip(), salt.strip().lower()):
        if candidate and candidate not in salt_candidates:
            salt_candidates.append(candidate)

    iteration_candidates = list(dict.fromkeys([iterations, 600000, 500000, 350000, 200000, 100000, 5000]))
    for salt_candidate in salt_candidates:
        for iteration_candidate in iteration_candidates:
            master_key = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                salt_candidate.encode("utf-8"),
                int(iteration_candidate),
                dklen=32,
            )
            for stretch_mode in ("expand", "extract_expand"):
                try:
                    user_key = decrypt_enc_string(wrapped_user_key, stretch_key(master_key, stretch_mode))
                except Exception:
                    continue
                if len(user_key) == 32:
                    user_key = stretch_key(user_key)
                if len(user_key) >= 64:
                    return user_key, salt_candidate, iteration_candidate, stretch_mode
    return None, None, None, None


def collect_recovery_material(paths):
    raw_blobs = []
    kdf_configs = []
    cipher_candidates = []
    folder_candidates = []

    for path in paths:
        records, raw = load_cache_records(path)
        raw_blobs.append(raw)
        for key_hint, value in records:
            parsed = decode_nested_json(value)
            if isinstance(parsed, dict) and "kdfType" in parsed and "iterations" in parsed:
                kdf_configs.append(parsed)
            elif "ciphers_ciphers" in key_hint and isinstance(parsed, dict) and parsed:
                cipher_candidates.append((path, key_hint, parsed))
            elif "folder_folders" in key_hint and isinstance(parsed, dict) and parsed:
                folder_candidates.append((path, key_hint, parsed))

    unlock = next((recover_unlock_from_raw(raw) for raw in raw_blobs if recover_unlock_from_raw(raw)), None)
    kdf = kdf_configs[-1] if kdf_configs else None
    ciphers = cipher_candidates[-1][2] if cipher_candidates else None
    folders = folder_candidates[-1][2] if folder_candidates else {}
    return unlock, kdf, ciphers, folders


def first_uri(login):
    for uri in (login or {}).get("uris") or []:
        if isinstance(uri, dict) and uri.get("uri"):
            return uri["uri"]
    return ""


def folder_name_by_id(folders):
    return {
        folder.get("id"): folder.get("name", "")
        for folder in folders.values()
        if isinstance(folder, dict) and folder.get("id")
    }


def write_bitwarden_csv(items, folders, out_path: Path):
    names = folder_name_by_id(folders)
    fieldnames = [
        "folder",
        "favorite",
        "type",
        "name",
        "notes",
        "fields",
        "login_uri",
        "login_username",
        "login_password",
        "login_totp",
    ]
    with out_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for item in items:
            item_type = item.get("type")
            login = item.get("login") if isinstance(item.get("login"), dict) else {}
            writer.writerow(
                {
                    "folder": names.get(item.get("folderId"), ""),
                    "favorite": "1" if item.get("favorite") else "",
                    "type": "login" if item_type == 1 else "note",
                    "name": item.get("name") or "",
                    "notes": item.get("notes") or "",
                    "fields": "",
                    "login_uri": first_uri(login),
                    "login_username": login.get("username") or "",
                    "login_password": login.get("password") or "",
                    "login_totp": login.get("totp") or "",
                }
            )


def parse_args():
    parser = argparse.ArgumentParser(
        description="Recover Bitwarden/Vaultwarden browser-extension LevelDB .ldb files to CSV.",
        epilog=(
            "The output CSV is plaintext. Use only on your own vault data, import it promptly, "
            "and delete it securely when finished."
        ),
    )
    parser.add_argument("ldb", nargs="+", type=Path, help="One or more .ldb files from the browser extension cache")
    parser.add_argument("-o", "--out", type=Path, default=Path("bitwarden-recovered.csv"), help="Output CSV path")
    return parser.parse_args()


def main():
    args = parse_args()
    for path in args.ldb:
        if not path.exists():
            raise SystemExit(f"Input file not found: {path}")

    unlock, kdf, encrypted_ciphers, encrypted_folders = collect_recovery_material(args.ldb)
    if not unlock:
        raise SystemExit("Could not find a masterPasswordUnlock record in the supplied .ldb files.")
    if not kdf:
        raise SystemExit("Could not find Bitwarden KDF settings in the supplied .ldb files.")
    if not encrypted_ciphers:
        raise SystemExit("Could not find a user_*_ciphers_ciphers vault record in the supplied .ldb files.")
    if int(kdf.get("kdfType", -1)) != 0:
        raise SystemExit(f"Unsupported KDF type {kdf.get('kdfType')}; this tool currently handles PBKDF2 only.")

    password = getpass.getpass("Master password: ")
    user_key, salt, iterations, stretch_mode = unwrap_user_key(
        password,
        unlock["salt"],
        int(kdf["iterations"]),
        unlock["wrapped_user_key"],
    )
    if not user_key:
        raise SystemExit("Master password did not unwrap the recovered Bitwarden user key.")

    try:
        ciphers = decrypt_value(encrypted_ciphers, user_key)
        folders = decrypt_value(encrypted_folders, user_key) if encrypted_folders else {}
    except Exception as exc:
        raise SystemExit(f"Decryption failed after key unwrap: {exc}") from exc

    items = [item for item in ciphers.values() if isinstance(item, dict)]
    write_bitwarden_csv(items, folders if isinstance(folders, dict) else {}, args.out)
    print(f"Wrote {len(items)} item(s) to {args.out}")
    if salt != unlock["salt"] or iterations != int(kdf["iterations"]) or stretch_mode != "expand":
        print("Note: recovered using fallback KDF/stretch parameters.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\nInterrupted.")
