#_______________----------PROJECT: WEB-BASED PASSWORD MANAGER-----------_______________
#-------Tech Stack: Python, Flask/Django, SQLite/MySQL, Cryptography Library-----

from flask import Flask, render_template, request, redirect, url_for, session
from flask_sqlalchemy import SQLAlchemy
from cryptography.fernet import Fernet
import os

# --- Load encryption key ---
# Make sure "secret.key" file exists before running
with open("secret.key", "rb") as key_file:
    key = key_file.read()
fernet = Fernet(key)

app = Flask(__name__)
app.secret_key = "supersecret"
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///passwords.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

# --- User Table ---
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)

# --- Credentials Table ---
class Credential(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    site = db.Column(db.String(100), nullable=False)
    username = db.Column(db.String(100), nullable=False)
    password = db.Column(db.String(200), nullable=False)  # encrypted
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

# --- Home ---
@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))

# --- Register ---
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        enc_password = fernet.encrypt(password.encode())
        user = User(username=username, password=enc_password)
        db.session.add(user)
        db.session.commit()
        return redirect(url_for("login"))
    return render_template("register.html")

# --- Login ---
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        user = User.query.filter_by(username=username).first()
        if user and fernet.decrypt(user.password).decode() == password:
            session["user_id"] = user.id
            return redirect(url_for("dashboard"))
    return render_template("login.html")

# --- Dashboard (Add/View Credentials) ---
@app.route("/dashboard", methods=["GET", "POST"])
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        site = request.form["site"]
        uname = request.form["username"]
        pwd = request.form["password"]

        enc_pwd = fernet.encrypt(pwd.encode())
        cred = Credential(site=site, username=uname, password=enc_pwd, user_id=session["user_id"])
        db.session.add(cred)
        db.session.commit()
        return redirect(url_for("dashboard"))

    creds = Credential.query.filter_by(user_id=session["user_id"]).all()
    return render_template("dashboard.html", creds=creds, fernet=fernet)

# --- Delete Credential ---
@app.route("/delete/<int:cred_id>")
def delete_cred(cred_id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    cred = Credential.query.get_or_404(cred_id)
    if cred.user_id == session["user_id"]:
        db.session.delete(cred)
        db.session.commit()
    return redirect(url_for("dashboard"))

# --- Logout ---
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# --- Run the App ---
if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True)
