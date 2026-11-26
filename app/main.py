"""NEXUS Day 1 identity-gated prototype. No remote protocol server is implemented."""
import os
import secrets
from datetime import datetime, timezone
from functools import wraps
from urllib.parse import urlparse

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
from authlib.integrations.flask_client import OAuth
from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import func

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get('NEXUS_SECRET_KEY') or secrets.token_hex(32),
    SQLALCHEMY_DATABASE_URI=os.environ.get('DATABASE_URL', 'sqlite:////tmp/nexus-dev.sqlite'),
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('NEXUS_SECURE_COOKIES', '1') == '1',
    PERMANENT_SESSION_LIFETIME=3600,
    WTF_CSRF_TIME_LIMIT=3600,
)
if os.environ.get('NEXUS_ENV') == 'production' and not os.environ.get('NEXUS_SECRET_KEY'):
    raise RuntimeError('NEXUS_SECRET_KEY required in production')
db = SQLAlchemy(app)
csrf = CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, default_limits=['120 per minute'], storage_uri=os.environ.get('RATELIMIT_STORAGE_URI', 'memory://'))
ph = PasswordHasher()
oauth = OAuth(app)
issuer = os.environ.get('OIDC_ISSUER', '').strip()
if issuer:
    oauth.register(name='external', client_id=os.environ['OIDC_CLIENT_ID'], client_secret=os.environ['OIDC_CLIENT_SECRET'],
                   server_metadata_url=issuer.rstrip('/') + '/.well-known/openid-configuration',
                   client_kwargs={'scope': 'openid email profile'})

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False)
    password_hash = db.Column(db.Text, nullable=True)
    role = db.Column(db.String(30), nullable=False, default='operator')
    totp_secret = db.Column(db.String(64), nullable=True)
    totp_enabled = db.Column(db.Boolean, nullable=False, default=False)
    oidc_subject = db.Column(db.String(512), unique=True, nullable=True)
    active = db.Column(db.Boolean, nullable=False, default=True)

class Audit(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, nullable=True)
    event = db.Column(db.String(80), nullable=False)
    timestamp = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

with app.app_context():
    db.create_all()  # Starter only: replace with versioned migrations before production.

def log(event, user_id=None):
    db.session.add(Audit(event=event, user_id=user_id))
    db.session.commit()

def current_user():
    uid = session.get('uid')
    return db.session.get(User, uid) if uid else None

def require_auth(view):
    @wraps(view)
    def inner(*args, **kwargs):
        user = current_user()
        if not user or not user.active or not session.get('mfa_verified'):
            return redirect(url_for('login'))
        return view(*args, **kwargs)
    return inner

@app.after_request
def headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Content-Security-Policy'] = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'"
    response.headers['Cache-Control'] = 'no-store'
    return response

@app.get('/healthz')
def health():
    return {'status': 'ok'}

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit('8 per minute')
def login():
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        user = db.session.query(User).filter_by(email=email, active=True).first()
        valid = False
        if user and user.password_hash:
            try:
                valid = ph.verify(user.password_hash, password)
            except (VerifyMismatchError, VerificationError):
                pass
        if valid:
            session.clear()
            session['pending_uid'] = user.id
            log('password_valid', user.id)
            return redirect(url_for('mfa'))
        log('login_failed')
        flash('Invalid credentials')
    return render_template('auth.html', title='Sign in', action='login', oidc=bool(issuer))

@app.route('/mfa', methods=['GET', 'POST'])
@limiter.limit('10 per minute')
def mfa():
    user = db.session.get(User, session.get('pending_uid')) if session.get('pending_uid') else None
    if not user or not user.active:
        return redirect(url_for('login'))
    if not user.totp_secret:
        user.totp_secret = pyotp.random_base32()
        db.session.commit()
    if request.method == 'POST':
        code = request.form.get('code', '').replace(' ', '')
        if pyotp.TOTP(user.totp_secret).verify(code, valid_window=1):
            user.totp_enabled = True
            db.session.commit()
            session.clear()
            session['uid'] = user.id
            session['mfa_verified'] = True
            session.permanent = True
            log('login_success', user.id)
            return redirect(url_for('workspace'))
        flash('Invalid authenticator code')
    uri = pyotp.TOTP(user.totp_secret).provisioning_uri(name=user.email, issuer_name='NEXUS') if not user.totp_enabled else None
    return render_template('auth.html', title='Authenticator verification', action='mfa', provisioning_uri=uri, secret=user.totp_secret if uri else None)

@app.get('/oidc/start')
@limiter.limit('10 per minute')
def oidc_start():
    if not issuer:
        abort(404)
    return oauth.external.authorize_redirect(url_for('oidc_callback', _external=True))

@app.get('/oidc/callback')
@limiter.limit('10 per minute')
def oidc_callback():
    if not issuer:
        abort(404)
    token = oauth.external.authorize_access_token()
    claims = token.get('userinfo') or oauth.external.userinfo(token=token)
    sub = str(claims['sub'])
    # JIT account creation deliberately disabled. Admin pre-provisions OIDC subject bindings.
    user = db.session.query(User).filter_by(oidc_subject=sub, active=True).first()
    if not user:
        log('oidc_unmapped')
        abort(403, 'OIDC identity not provisioned by administrator')
    session.clear()
    session['pending_uid'] = user.id
    log('oidc_valid', user.id)
    return redirect(url_for('mfa'))

@app.post('/logout')
@require_auth
def logout():
    log('logout', current_user().id)
    session.clear()
    return redirect(url_for('login'))

@app.get('/')
@require_auth
def workspace():
    return render_template('workspace.html', signed_in_email=current_user().email)

@app.cli.command('create-user')
def create_user():
    import getpass
    email = input('Email: ').strip().lower()
    role = input('Role [operator/admin/auditor]: ').strip().lower() or 'operator'
    if role not in ('operator', 'admin', 'auditor'):
        raise ValueError('Invalid role')
    password = getpass.getpass('Password (minimum 12 characters): ')
    if len(password) < 12:
        raise ValueError('Password too short')
    user = User(email=email, password_hash=ph.hash(password), role=role)
    db.session.add(user)
    db.session.commit()
    print('User created. TOTP enrollment required on first login.')

@app.cli.command('bind-oidc')
def bind_oidc():
    email = input('Existing user email: ').strip().lower()
    sub = input('Verified provider subject (sub): ').strip()
    user = db.session.query(User).filter_by(email=email).first()
    if not user or not sub:
        raise ValueError('User not found or subject empty')
    user.oidc_subject = sub
    db.session.commit()
    print('OIDC subject linked.')
