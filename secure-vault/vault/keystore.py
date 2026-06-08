"""
Key Store - manages master key derivation and per-file key wrapping.
Stored on disk as keystore.json (never stores plaintext keys).

Schema:
{
  "salt": "<hex>",
  "iterations": 10000,
  "files": {
    "<file_id>": {
      "wrapped_key": "<hex>",   // file_key encrypted by master_key
      "sm3_digest": "<hex>"     // SM3 hash of plaintext file for integrity
    }
  }
}
"""

import json
import os
from core.kdf import derive_master_key, generate_file_key, wrap_key, unwrap_key
from core.sm3 import sm3_hash


KEYSTORE_FILE = 'keystore.json'


class KeyStore:
    def __init__(self, vault_dir: str):
        self.vault_dir = vault_dir
        self.path = os.path.join(vault_dir, KEYSTORE_FILE)
        self._data = None
        self._master_key = None

    def _load(self):
        if os.path.exists(self.path):
            with open(self.path, 'r') as f:
                self._data = json.load(f)
        else:
            self._data = {'salt': None, 'iterations': 10000, 'files': {}}

    def _save(self):
        with open(self.path, 'w') as f:
            json.dump(self._data, f, indent=2)

    def initialize(self, password: str):
        """Create a new keystore with the given password."""
        self._load()
        master_key, salt = derive_master_key(password, iterations=self._data['iterations'])
        self._data['salt'] = salt.hex()
        self._master_key = master_key
        self._save()

    def unlock(self, password: str) -> bool:
        """Unlock keystore with password. Returns True on success."""
        self._load()
        if self._data['salt'] is None:
            return False
        salt = bytes.fromhex(self._data['salt'])
        master_key, _ = derive_master_key(password, salt=salt, iterations=self._data['iterations'])
        self._master_key = master_key
        return True

    def lock(self):
        self._master_key = None

    def is_unlocked(self) -> bool:
        return self._master_key is not None

    def is_initialized(self) -> bool:
        self._load()
        return self._data.get('salt') is not None

    def add_file(self, file_id: str, plaintext: bytes) -> bytes:
        """
        Generate a file key, wrap it, store digest.
        Returns the plaintext file_key for immediate encryption use.
        """
        assert self.is_unlocked(), "Keystore is locked"
        file_key = generate_file_key()
        wrapped = wrap_key(file_key, self._master_key)
        digest = sm3_hash(plaintext).hex()
        self._data['files'][file_id] = {
            'wrapped_key': wrapped.hex(),
            'sm3_digest': digest,
        }
        self._save()
        return file_key

    def get_file_key(self, file_id: str) -> bytes:
        """Retrieve and unwrap the file key."""
        assert self.is_unlocked(), "Keystore is locked"
        entry = self._data['files'].get(file_id)
        if entry is None:
            raise KeyError(f"No key for file_id: {file_id}")
        wrapped = bytes.fromhex(entry['wrapped_key'])
        return unwrap_key(wrapped, self._master_key)

    def verify_integrity(self, file_id: str, plaintext: bytes) -> bool:
        """Verify SM3 digest of decrypted file."""
        entry = self._data['files'].get(file_id)
        if entry is None:
            return False
        return sm3_hash(plaintext).hex() == entry['sm3_digest']

    def remove_file(self, file_id: str):
        if file_id in self._data['files']:
            del self._data['files'][file_id]
            self._save()

    def list_file_ids(self) -> list:
        self._load()
        return list(self._data.get('files', {}).keys())
