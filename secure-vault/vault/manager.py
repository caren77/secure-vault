"""
Vault Manager - handles file add/remove/export/list operations.
Encrypted files stored in vault_dir/files/ with .enc extension.

File format on disk:
  [IV 16 bytes] + [SM4-CBC ciphertext]

Metadata (filename mapping) stored in vault_dir/meta.json:
{
  "<file_id>": {
    "original_name": "report.pdf",
    "size": 12345,
    "added_at": "2024-01-01T00:00:00"
  }
}
"""

import json
import os
import uuid
from datetime import datetime

from core.sm4 import sm4_encrypt_cbc, sm4_decrypt_cbc
from vault.keystore import KeyStore


META_FILE = 'meta.json'
FILES_DIR = 'files'


class VaultManager:
    def __init__(self, vault_dir: str):
        self.vault_dir = vault_dir
        self.files_dir = os.path.join(vault_dir, FILES_DIR)
        self.meta_path = os.path.join(vault_dir, META_FILE)
        self.keystore = KeyStore(vault_dir)
        os.makedirs(self.files_dir, exist_ok=True)

    def _load_meta(self) -> dict:
        if os.path.exists(self.meta_path):
            with open(self.meta_path, 'r') as f:
                return json.load(f)
        return {}

    def _save_meta(self, meta: dict):
        with open(self.meta_path, 'w') as f:
            json.dump(meta, f, indent=2)

    def is_initialized(self) -> bool:
        return self.keystore.is_initialized()

    def initialize(self, password: str):
        """Set up a new vault with the given password."""
        self.keystore.initialize(password)

    def unlock(self, password: str) -> bool:
        return self.keystore.unlock(password)

    def lock(self):
        self.keystore.lock()

    def is_unlocked(self) -> bool:
        return self.keystore.is_unlocked()

    def add_file(self, source_path: str) -> dict:
        """
        Encrypt and add a file into the vault.
        Returns file metadata dict.
        """
        assert self.is_unlocked(), "Vault is locked"
        original_name = os.path.basename(source_path)
        with open(source_path, 'rb') as f:
            plaintext = f.read()

        file_id = str(uuid.uuid4())
        file_key = self.keystore.add_file(file_id, plaintext)

        iv, ciphertext = sm4_encrypt_cbc(plaintext, file_key)
        enc_path = os.path.join(self.files_dir, file_id + '.enc')
        with open(enc_path, 'wb') as f:
            f.write(iv + ciphertext)

        meta = self._load_meta()
        entry = {
            'original_name': original_name,
            'size': len(plaintext),
            'added_at': datetime.now().isoformat(timespec='seconds'),
        }
        meta[file_id] = entry
        self._save_meta(meta)
        return {'file_id': file_id, **entry}

    def add_file_bytes(self, filename: str, data: bytes) -> dict:
        """
        Encrypt and add raw bytes into the vault (for web upload).
        Returns file metadata dict.
        """
        assert self.is_unlocked(), "Vault is locked"
        file_id = str(uuid.uuid4())
        file_key = self.keystore.add_file(file_id, data)

        iv, ciphertext = sm4_encrypt_cbc(data, file_key)
        enc_path = os.path.join(self.files_dir, file_id + '.enc')
        with open(enc_path, 'wb') as f:
            f.write(iv + ciphertext)

        meta = self._load_meta()
        entry = {
            'original_name': filename,
            'size': len(data),
            'added_at': datetime.now().isoformat(timespec='seconds'),
        }
        meta[file_id] = entry
        self._save_meta(meta)
        return {'file_id': file_id, **entry}

    def export_file(self, file_id: str, dest_path: str) -> bool:
        """
        Decrypt and export a file to dest_path.
        Returns True if integrity check passed.
        """
        assert self.is_unlocked(), "Vault is locked"
        enc_path = os.path.join(self.files_dir, file_id + '.enc')
        if not os.path.exists(enc_path):
            raise FileNotFoundError(f"Encrypted file not found: {file_id}")

        with open(enc_path, 'rb') as f:
            raw = f.read()
        iv = raw[:16]
        ciphertext = raw[16:]

        file_key = self.keystore.get_file_key(file_id)
        plaintext = sm4_decrypt_cbc(ciphertext, file_key, iv)

        integrity_ok = self.keystore.verify_integrity(file_id, plaintext)
        with open(dest_path, 'wb') as f:
            f.write(plaintext)
        return integrity_ok

    def get_file_bytes(self, file_id: str) -> tuple:
        """
        Decrypt and return (plaintext_bytes, integrity_ok, original_name).
        """
        assert self.is_unlocked(), "Vault is locked"
        enc_path = os.path.join(self.files_dir, file_id + '.enc')
        if not os.path.exists(enc_path):
            raise FileNotFoundError(f"Encrypted file not found: {file_id}")

        with open(enc_path, 'rb') as f:
            raw = f.read()
        iv = raw[:16]
        ciphertext = raw[16:]

        file_key = self.keystore.get_file_key(file_id)
        plaintext = sm4_decrypt_cbc(ciphertext, file_key, iv)
        integrity_ok = self.keystore.verify_integrity(file_id, plaintext)

        meta = self._load_meta()
        original_name = meta.get(file_id, {}).get('original_name', file_id)
        return plaintext, integrity_ok, original_name

    def remove_file(self, file_id: str):
        """Remove a file from the vault (deletes encrypted copy and keys)."""
        enc_path = os.path.join(self.files_dir, file_id + '.enc')
        if os.path.exists(enc_path):
            os.remove(enc_path)
        self.keystore.remove_file(file_id)
        meta = self._load_meta()
        if file_id in meta:
            del meta[file_id]
            self._save_meta(meta)

    def list_files(self) -> list:
        """Return list of file metadata dicts."""
        meta = self._load_meta()
        result = []
        for file_id, info in meta.items():
            result.append({'file_id': file_id, **info})
        result.sort(key=lambda x: x.get('added_at', ''), reverse=True)
        return result
