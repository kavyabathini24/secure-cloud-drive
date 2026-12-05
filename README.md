# Secure Cloud Drive with Hybrid Encryption

A Flask + SQLite student project demonstrating secure file storage.

## Features
- Signup/login with password hashing
- AES-256-GCM file encryption
- RSA-2048 OAEP (SHA-256) protection for each AES key
- SHA-512 integrity check before download
- User-specific file listing, download and delete

## Run on Windows
1. `py -m venv venv`
2. `venv\\Scripts\\activate`
3. `pip install -r requirements.txt`
4. `python app.py`
5. Open http://127.0.0.1:5000

The app creates its database, RSA keys and encrypted file storage inside `instance/` at first run.

## Important
`instance/` is excluded from Git because it contains the RSA private key, database and uploaded files. Keep a secure backup of the private key and corresponding database/storage: losing the key means previously encrypted files cannot be decrypted. Set a strong `SECRET_KEY` environment variable and use a production server with HTTPS before any real deployment. This is an educational project; do not expose Flask debug mode publicly.
