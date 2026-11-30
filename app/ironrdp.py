"""Devolutions Gateway provisioner tokens for the IronRDP web client.

The browser receives a short-lived RS256 association token scoped to the
validated target. It contains no RDP password: NLA credentials are not delegated
until a JWE credential path is configured; Guacamole remains the default for
stored-credential RDP.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import time
import uuid

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


class TokenError(RuntimeError):
    pass


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode('ascii').rstrip('=')


def _key_path(app) -> str:
    return app.config.get('NEXUS_IRONRDP_PROVISIONER_KEY_FILE') or ''


def load_private_key(app):
    path = _key_path(app)
    if not path or not os.path.exists(path):
        raise TokenError('provisioner private key is not configured')
    try:
        with open(path, 'rb') as handle:
            return serialization.load_pem_private_key(handle.read(), password=None)
    except (OSError, ValueError) as exc:
        raise TokenError('provisioner private key is invalid') from exc


def sign_association(app, host: str, port: int) -> str:
    key = load_private_key(app)
    gateway_id = app.config.get('NEXUS_IRONRDP_GATEWAY_ID') or ''
    ttl = int(app.config.get('NEXUS_IRONRDP_TOKEN_TTL_SECONDS', 120))
    now = int(time.time())
    claims = {
        'dst_hst': f'{host}:{port}',
        'jet_cm': 'fwd',
        'jet_ap': 'rdp',
        'iat': now,
        'nbf': now - 5,
        'exp': now + ttl,
        'jti': str(uuid.uuid4()),
        'type': 'association',
    }
    if gateway_id:
        claims['jet_gw_id'] = gateway_id
    header = {'alg': 'RS256', 'typ': 'JWT', 'cty': 'ASSOCIATION'}
    signing_input = '.'.join((_b64(json.dumps(header, separators=(',', ':')).encode()),
                              _b64(json.dumps(claims, separators=(',', ':')).encode())))
    signature = key.sign(signing_input.encode('ascii'), padding.PKCS1v15(), hashes.SHA256())
    return f'{signing_input}.{_b64(signature)}'


def sign_scope(app, scope: str) -> str:
    key = load_private_key(app)
    ttl = int(app.config.get('NEXUS_IRONRDP_TOKEN_TTL_SECONDS', 120))
    now = int(time.time())
    claims = {'exp': now + ttl, 'nbf': now - 5, 'jti': str(uuid.uuid4()),
              'scope': scope}
    gateway_id = app.config.get('NEXUS_IRONRDP_GATEWAY_ID') or ''
    if gateway_id:
        claims['jet_gw_id'] = gateway_id
    header = {'alg': 'RS256', 'typ': 'JWT', 'cty': 'SCOPE'}
    signing_input = '.'.join((_b64(json.dumps(header, separators=(',', ':')).encode()),
                              _b64(json.dumps(claims, separators=(',', ':')).encode())))
    signature = key.sign(signing_input.encode('ascii'), padding.PKCS1v15(), hashes.SHA256())
    return f'{signing_input}.{_b64(signature)}'


def provision_credentials(app, association_token: str, username: str,
                          password: str) -> tuple[str, str]:
    """Push the real target credential to Gateway; return browser-safe fakes.

    Uses the Gateway preflight API (current supported path after the dst_pwd
    claim removal). The browser only ever receives the proxy credential.
    """
    import requests
    url = (app.config.get('NEXUS_IRONRDP_PREFLIGHT_URL')
           or 'http://gateway:7171/jet/preflight')
    scope_token = sign_scope(app, 'gateway.preflight')
    proxy_user = f'nexus-{uuid.uuid4().hex[:12]}'
    proxy_password = secrets.token_urlsafe(24)
    operation_id = str(uuid.uuid4())
    payload = [{
        'id': operation_id,
        'kind': 'provision-credentials',
        'token': association_token,
        'proxy_credential': {'kind': 'username-password',
                             'username': proxy_user, 'password': proxy_password},
        'target_credential': {'kind': 'username-password',
                              'username': username, 'password': password},
    }]
    verify = bool(app.config.get('NEXUS_IRONRDP_PREFLIGHT_VERIFY', True))
    try:
        response = requests.post(f'{url}?token={scope_token}', json=payload,
                                 timeout=8, verify=verify)
    except requests.RequestException as exc:
        raise TokenError('gateway preflight is unreachable') from exc
    if response.status_code != 200:
        raise TokenError('gateway rejected credential delegation')
    try:
        results = response.json()
    except ValueError as exc:
        raise TokenError('gateway returned an invalid preflight response') from exc
    for item in results if isinstance(results, list) else []:
        if item.get('operation_id') == operation_id:
            if item.get('kind') == 'ack':
                return proxy_user, proxy_password
            raise TokenError(item.get('alert_message') or 'credential delegation failed')
    raise TokenError('gateway did not acknowledge credential delegation')


def public_key_pem(private_key) -> bytes:
    """Test helper: derive the public key PEM that Gateway must trust."""
    return private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
