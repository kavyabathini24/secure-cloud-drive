
import os
import sqlite3
import uuid
import hashlib
import base64

from io import BytesIO
from functools import wraps

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, send_file
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from werkzeug.utils import secure_filename

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes


# --------------------------------------------------
# APPLICATION CONFIGURATION
# --------------------------------------------------

BASE = os.path.abspath(os.path.dirname(__file__))

INSTANCE = os.path.join(BASE, "instance")
STORAGE = os.path.join(INSTANCE, "storage")
KEYS = os.path.join(INSTANCE, "keys")

DB = os.path.join(INSTANCE, "cloud_drive.db")

PRIV = os.path.join(KEYS, "private_key.pem")
PUB = os.path.join(KEYS, "public_key.pem")

os.makedirs(STORAGE, exist_ok=True)
os.makedirs(KEYS, exist_ok=True)

app = Flask(__name__)

# Use an environment variable for the Flask secret.
# A random fallback is suitable for local development.
app.secret_key = os.environ.get("SECRET_KEY") or os.urandom(32)

app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024


# --------------------------------------------------
# DATABASE CONNECTION
# --------------------------------------------------

def db():
    connection = sqlite3.connect(DB)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with db() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS files (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL,
                original_name TEXT NOT NULL,
                stored_name TEXT NOT NULL,
                wrapped_key TEXT NOT NULL,
                sha512_hash TEXT NOT NULL,
                uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)


# --------------------------------------------------
# RSA-2048 KEY GENERATION
# --------------------------------------------------

def keys():

    if not (os.path.exists(PRIV) and os.path.exists(PUB)):

        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )

        public_key = private_key.public_key()

        with open(PRIV, "wb") as f:
            f.write(
                private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption()
                )
            )

        with open(PUB, "wb") as f:
            f.write(
                public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo
                )
            )

    with open(PRIV, "rb") as f:
        private_key = serialization.load_pem_private_key(
            f.read(), password=None
        )

    with open(PUB, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())

    return private_key, public_key


PRIVATE, PUBLIC = keys()

init_db()


# --------------------------------------------------
# LOGIN AUTHENTICATION
# --------------------------------------------------

def auth(fn):

    @wraps(fn)
    def inner(*args, **kwargs):

        if "uid" not in session:
            return redirect(url_for("login"))

        return fn(*args, **kwargs)

    return inner


# --------------------------------------------------
# SHA-512 FILE INTEGRITY
# --------------------------------------------------

def digest(data):
    return hashlib.sha512(data).hexdigest()


# --------------------------------------------------
# AES-256-GCM ENCRYPTION
# RSA-OAEP SHA-256 KEY ENCRYPTION
# --------------------------------------------------

def encrypt(data):

    # Generate AES-256 key
    key = AESGCM.generate_key(bit_length=256)

    # Generate 12-byte nonce
    nonce = os.urandom(12)

    # Encrypt file data
    encrypted_data = nonce + AESGCM(key).encrypt(
        nonce, data, None
    )

    # Encrypt AES key using RSA public key
    wrapped_key = PUBLIC.encrypt(
        key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return encrypted_data, base64.b64encode(wrapped_key).decode()


# --------------------------------------------------
# FILE DECRYPTION
# --------------------------------------------------

def decrypt(encrypted_data, wrapped_key):

    # Recover AES key using RSA private key
    key = PRIVATE.decrypt(
        base64.b64decode(wrapped_key),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    nonce = encrypted_data[:12]
    ciphertext = encrypted_data[12:]

    return AESGCM(key).decrypt(
        nonce, ciphertext, None
    )


# --------------------------------------------------
# HOME PAGE
# --------------------------------------------------

@app.route("/")
def home():

    if "uid" in session:
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# --------------------------------------------------
# USER SIGNUP
# --------------------------------------------------

@app.route("/signup", methods=["GET", "POST"])
def signup():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if len(username) < 3 or len(password) < 8:

            flash(
                "Username needs 3+ characters and password needs 8+ characters.",
                "error"
            )

        else:

            try:

                with db() as connection:

                    connection.execute(
                        "INSERT INTO users(username, password_hash) VALUES (?, ?)",
                        (
                            username,
                            generate_password_hash(password)
                        )
                    )

                flash("Account created successfully. Please log in.", "success")

                return redirect(url_for("login"))

            except sqlite3.IntegrityError:

                flash("Username already exists.", "error")

    return render_template("signup.html")


# --------------------------------------------------
# USER LOGIN
# --------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        with db() as connection:

            user = connection.execute(
                "SELECT * FROM users WHERE username = ?",
                (username,)
            ).fetchone()

        if user and check_password_hash(
            user["password_hash"], password
        ):

            session.clear()

            session["uid"] = user["id"]
            session["username"] = user["username"]

            return redirect(url_for("dashboard"))

        flash("Invalid username or password.", "error")

    return render_template("login.html")


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

@app.route("/dashboard")
@auth
def dashboard():

    with db() as connection:

        files = connection.execute(
            """
            SELECT * FROM files
            WHERE user_id = ?
            ORDER BY uploaded_at DESC
            """,
            (session["uid"],)
        ).fetchall()

    return render_template(
        "dashboard.html",
        files=files
    )


# --------------------------------------------------
# SECURE FILE UPLOAD
# --------------------------------------------------

@app.route("/upload", methods=["POST"])
@auth
def upload():

    file = request.files.get("file")

    if not file or not file.filename:

        flash("Choose a file first.", "error")

        return redirect(url_for("dashboard"))

    filename = secure_filename(file.filename) or "uploaded_file"

    raw_data = file.read()

    if not raw_data:

        flash("File is empty.", "error")

        return redirect(url_for("dashboard"))

    # Encrypt uploaded file
    encrypted_data, wrapped_key = encrypt(raw_data)

    # Generate unique encrypted filename
    stored_name = uuid.uuid4().hex + ".enc"

    path = os.path.join(STORAGE, stored_name)

    with open(path, "wb") as output:
        output.write(encrypted_data)

    try:

        with db() as connection:

            connection.execute(
                """
                INSERT INTO files(
                    user_id,
                    original_name,
                    stored_name,
                    wrapped_key,
                    sha512_hash
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    session["uid"],
                    filename,
                    stored_name,
                    wrapped_key,
                    digest(encrypted_data)
                )
            )

    except Exception:

        if os.path.exists(path):
            os.remove(path)

        raise

    flash(
        "File encrypted and uploaded successfully!",
        "success"
    )

    return redirect(url_for("dashboard"))


# --------------------------------------------------
# DOWNLOAD AND DECRYPT FILE
# --------------------------------------------------

@app.route("/download/<int:fid>")
@auth
def download(fid):

    with db() as connection:

        row = connection.execute(
            """
            SELECT * FROM files
            WHERE id = ? AND user_id = ?
            """,
            (fid, session["uid"])
        ).fetchone()

    if not row:

        flash("File not found.", "error")

        return redirect(url_for("dashboard"))

    path = os.path.join(STORAGE, row["stored_name"])

    if not os.path.isfile(path):

        flash("Encrypted file missing.", "error")

        return redirect(url_for("dashboard"))

    with open(path, "rb") as f:
        encrypted_data = f.read()

    # Verify SHA-512 integrity
    if digest(encrypted_data) != row["sha512_hash"]:

        flash("Integrity check failed!", "error")

        return redirect(url_for("dashboard"))

    try:

        # Decrypt encrypted file
        clear_data = decrypt(
            encrypted_data,
            row["wrapped_key"]
        )

    except Exception:

        flash(
            "Decryption failed. Check the RSA private key.",
            "error"
        )

        return redirect(url_for("dashboard"))

    return send_file(
        BytesIO(clear_data),
        as_attachment=True,
        download_name=row["original_name"]
    )


# --------------------------------------------------
# DELETE FILE
# --------------------------------------------------

@app.route("/delete/<int:fid>", methods=["POST"])
@auth
def delete(fid):

    with db() as connection:

        row = connection.execute(
            """
            SELECT * FROM files
            WHERE id = ? AND user_id = ?
            """,
            (fid, session["uid"])
        ).fetchone()

        if row:

            path = os.path.join(STORAGE, row["stored_name"])

            if os.path.isfile(path):
                os.remove(path)

            connection.execute(
                "DELETE FROM files WHERE id = ? AND user_id = ?",
                (fid, session["uid"])
            )

            flash("File deleted successfully.", "success")

        else:

            flash("File not found.", "error")

    return redirect(url_for("dashboard"))


# --------------------------------------------------
# LOGOUT
# --------------------------------------------------

@app.route("/logout")
def logout():

    session.clear()

    return redirect(url_for("login"))


# --------------------------------------------------
# FILE SIZE ERROR
# --------------------------------------------------

@app.errorhandler(413)
def too_big(error):

    flash("Maximum upload size is 16 MB.", "error")

    return redirect(url_for("dashboard"))


# --------------------------------------------------
# RUN APPLICATION
# --------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
