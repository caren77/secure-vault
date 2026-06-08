"""
Secure Vault - Flask Web Application
"""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from flask import (
    Flask, request, jsonify, send_file, session,
    render_template
)
from vault.manager import VaultManager
import io

app = Flask(__name__)
app.secret_key = os.urandom(32)

VAULT_DIR = os.path.join(os.path.dirname(__file__), 'vault_data')
os.makedirs(VAULT_DIR, exist_ok=True)

vault = VaultManager(VAULT_DIR)


def _err(msg, code=400):
    return jsonify({'success': False, 'error': msg}), code


def _ok(data=None):
    resp = {'success': True}
    if data:
        resp.update(data)
    return jsonify(resp)


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/status')
def api_status():
    return _ok({
        'initialized': vault.is_initialized(),
        'unlocked': vault.is_unlocked(),
    })


@app.route('/api/init', methods=['POST'])
def api_init():
    if vault.is_initialized():
        return _err('Vault already initialized')
    data = request.get_json()
    password = data.get('password', '').strip()
    if len(password) < 6:
        return _err('Password must be at least 6 characters')
    vault.initialize(password)
    vault.unlock(password)
    return _ok({'message': 'Vault initialized successfully'})


@app.route('/api/unlock', methods=['POST'])
def api_unlock():
    data = request.get_json()
    password = data.get('password', '')
    try:
        ok = vault.unlock(password)
    except Exception as e:
        return _err(str(e))
    if not ok:
        return _err('Incorrect password', 401)
    return _ok({'message': 'Vault unlocked'})


@app.route('/api/lock', methods=['POST'])
def api_lock():
    vault.lock()
    return _ok({'message': 'Vault locked'})


@app.route('/api/files', methods=['GET'])
def api_list_files():
    if not vault.is_unlocked():
        return _err('Vault is locked', 401)
    files = vault.list_files()
    return _ok({'files': files})


@app.route('/api/files/upload', methods=['POST'])
def api_upload():
    if not vault.is_unlocked():
        return _err('Vault is locked', 401)
    if 'file' not in request.files:
        return _err('No file provided')
    f = request.files['file']
    if f.filename == '':
        return _err('Empty filename')
    data = f.read()
    try:
        entry = vault.add_file_bytes(f.filename, data)
    except Exception as e:
        return _err(str(e))
    return _ok({'file': entry})


@app.route('/api/files/<file_id>/download', methods=['GET'])
def api_download(file_id):
    if not vault.is_unlocked():
        return _err('Vault is locked', 401)
    try:
        plaintext, integrity_ok, original_name = vault.get_file_bytes(file_id)
    except FileNotFoundError:
        return _err('File not found', 404)
    except Exception as e:
        return _err(str(e))
    if not integrity_ok:
        return _err('Integrity check failed - file may be corrupted', 409)
    return send_file(
        io.BytesIO(plaintext),
        download_name=original_name,
        as_attachment=True,
    )


@app.route('/api/files/<file_id>', methods=['DELETE'])
def api_delete(file_id):
    if not vault.is_unlocked():
        return _err('Vault is locked', 401)
    try:
        vault.remove_file(file_id)
    except Exception as e:
        return _err(str(e))
    return _ok({'message': 'File removed'})


if __name__ == '__main__':
    app.run(debug=True, port=5000)
