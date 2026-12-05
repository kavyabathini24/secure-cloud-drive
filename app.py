import os, sqlite3, uuid, hashlib, base64
from io import BytesIO
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes

BASE=os.path.abspath(os.path.dirname(__file__))
INSTANCE=os.path.join(BASE,"instance"); STORAGE=os.path.join(INSTANCE,"storage"); KEYS=os.path.join(INSTANCE,"keys")
DB=os.path.join(INSTANCE,"cloud_drive.db"); PRIV=os.path.join(KEYS,"private_key.pem"); PUB=os.path.join(KEYS,"public_key.pem")
os.makedirs(STORAGE,exist_ok=True); os.makedirs(KEYS,exist_ok=True)
app=Flask(__name__); app.secret_key=os.environ.get("SECRET_KEY","change-this-development-secret"); app.config["MAX_CONTENT_LENGTH"]=16*1024*1024

def db():
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; return c
def init_db():
    with db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL)")
        c.execute("""CREATE TABLE IF NOT EXISTS files(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL,original_name TEXT NOT NULL,stored_name TEXT NOT NULL,wrapped_key TEXT NOT NULL,sha512_hash TEXT NOT NULL,uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(user_id) REFERENCES users(id))""")
def keys():
    if not (os.path.exists(PRIV) and os.path.exists(PUB)):
        k=rsa.generate_private_key(public_exponent=65537,key_size=2048); p=k.public_key()
        open(PRIV,"wb").write(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        open(PUB,"wb").write(p.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
    return (serialization.load_pem_private_key(open(PRIV,"rb").read(),None),serialization.load_pem_public_key(open(PUB,"rb").read()))
PRIVATE,PUBLIC=keys(); init_db()
def auth(fn):
    @wraps(fn)
    def inner(*a,**kw):
        if "uid" not in session: return redirect(url_for("login"))
        return fn(*a,**kw)
    return inner
def digest(b): return hashlib.sha512(b).hexdigest()
def encrypt(data):
    key=AESGCM.generate_key(256); nonce=os.urandom(12); enc=nonce+AESGCM(key).encrypt(nonce,data,None)
    wrapped=PUBLIC.encrypt(key,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))
    return enc,base64.b64encode(wrapped).decode()
def decrypt(enc,wrapped):
    key=PRIVATE.decrypt(base64.b64decode(wrapped),padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))
    return AESGCM(key).decrypt(enc[:12],enc[12:],None)
@app.route("/")
def home(): return redirect(url_for("dashboard") if "uid" in session else url_for("login"))
@app.route("/signup",methods=["GET","POST"])
def signup():
    if request.method=="POST":
        u=request.form.get("username","").strip(); p=request.form.get("password","")
        if len(u)<3 or len(p)<8: flash("Username needs 3+ characters and password needs 8+ characters.","error")
        else:
            try:
                with db() as c: c.execute("INSERT INTO users(username,password_hash) VALUES(?,?)",(u,generate_password_hash(p)))
                flash("Account created. Please log in.","success"); return redirect(url_for("login"))
            except sqlite3.IntegrityError: flash("Username already exists.","error")
    return render_template("signup.html")
@app.route("/login",methods=["GET","POST"])
def login():
    if request.method=="POST":
        with db() as c: user=c.execute("SELECT * FROM users WHERE username=?",(request.form.get("username","").strip(),)).fetchone()
        if user and check_password_hash(user["password_hash"],request.form.get("password","")):
            session.clear(); session["uid"]=user["id"]; session["username"]=user["username"]; return redirect(url_for("dashboard"))
        flash("Invalid username or password.","error")
    return render_template("login.html")
@app.route("/dashboard")
@auth
def dashboard():
    with db() as c: rows=c.execute("SELECT * FROM files WHERE user_id=? ORDER BY uploaded_at DESC",(session["uid"],)).fetchall()
    return render_template("dashboard.html",files=rows)
@app.route("/upload",methods=["POST"])
@auth
def upload():
    f=request.files.get("file")
    if not f or not f.filename: flash("Choose a file first.","error"); return redirect(url_for("dashboard"))
    name=secure_filename(f.filename) or "uploaded_file"; raw=f.read()
    if not raw: flash("File is empty.","error"); return redirect(url_for("dashboard"))
    enc,wrapped=encrypt(raw); stored=uuid.uuid4().hex+".enc"; path=os.path.join(STORAGE,stored)
    with open(path,"wb") as out: out.write(enc)
    try:
        with db() as c: c.execute("INSERT INTO files(user_id,original_name,stored_name,wrapped_key,sha512_hash) VALUES(?,?,?,?,?)",(session["uid"],name,stored,wrapped,digest(enc)))
    except Exception:
        if os.path.exists(path): os.remove(path)
        raise
    flash("File encrypted and uploaded successfully!","success"); return redirect(url_for("dashboard"))
@app.route("/download/<int:fid>")
@auth
def download(fid):
    with db() as c: row=c.execute("SELECT * FROM files WHERE id=? AND user_id=?",(fid,session["uid"])).fetchone()
    if not row: flash("File not found.","error"); return redirect(url_for("dashboard"))
    path=os.path.join(STORAGE,row["stored_name"])
    if not os.path.isfile(path): flash("Encrypted file missing.","error"); return redirect(url_for("dashboard"))
    enc=open(path,"rb").read()
    if digest(enc)!=row["sha512_hash"]: flash("Integrity check failed!","error"); return redirect(url_for("dashboard"))
    try: clear=decrypt(enc,row["wrapped_key"])
    except Exception: flash("Decryption failed. Check the RSA private key.","error"); return redirect(url_for("dashboard"))
    return send_file(BytesIO(clear),as_attachment=True,download_name=row["original_name"])
@app.route("/delete/<int:fid>",methods=["POST"])
@auth
def delete(fid):
    with db() as c:
        row=c.execute("SELECT * FROM files WHERE id=? AND user_id=?",(fid,session["uid"])).fetchone()
        if row:
            path=os.path.join(STORAGE,row["stored_name"])
            if os.path.isfile(path): os.remove(path)
            c.execute("DELETE FROM files WHERE id=? AND user_id=?",(fid,session["uid"]))
    flash("File deleted.","success"); return redirect(url_for("dashboard"))
@app.route("/logout")
def logout(): session.clear(); return redirect(url_for("login"))
@app.errorhandler(413)
def too_big(e): flash("Maximum upload size is 16 MB.","error"); return redirect(url_for("dashboard"))
if __name__=="__main__": app.run(debug=True)
