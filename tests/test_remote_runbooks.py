"""Operational documentation checks for the native remote providers (Task 9).

These are presence checks, not prose-quality checks: the runbooks are the
operator contract for updating, staging, promoting and rolling back the
IronRDP/noVNC providers, so the workflow steps and the release/migration
gates must stay in the documents even as wording is edited.

The Guacamole migration gate is asserted verbatim. The redirect is untouched
by this plan; removing it requires a separate, explicit decision.
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UPDATE = ROOT / 'docs' / 'runbooks' / 'remote-providers-update.md'
STAGING = ROOT / 'docs' / 'runbooks' / 'remote-providers-staging.md'
README = ROOT / 'README.md'
SECRETS = ROOT / 'docs' / 'secrets.md'
RELEASE_NOTES = ROOT / 'docs' / 'RELEASE-NOTES.md'
INVENTORY = ROOT / 'docs' / 'upstream' / 'remote-providers-inventory.md'
COMPOSE = ROOT / 'compose.yaml'
ENV_EXAMPLE = ROOT / '.env.example'

MIGRATION_GATE = 'Guacamole redirect remains until explicit migration decision'


def read_text(path):
    return Path(path).read_text(encoding='utf-8')


def assert_phrases(text, phrases, where):
    """Fail with every missing phrase, not just the first one."""
    lowered = text.lower()
    missing = [phrase for phrase in phrases if phrase.lower() not in lowered]
    assert not missing, f'{where} is missing: {missing}'


def test_runbooks_cover_update_staging_rollback():
    update = read_text(UPDATE)
    staging = read_text(STAGING)
    for phrase in ('approval', 'staging', 'rollback', 'no auto-deploy'):
        assert phrase in update.lower() and phrase in staging.lower()
    assert MIGRATION_GATE in staging


def test_update_runbook_covers_the_full_change_workflow():
    update = read_text(UPDATE)
    assert_phrases(update, (
        'detect',
        'branch',
        'bump',
        'compatibility',
        'rebuild',
        'test',
        'report',
        'review',
        'staging',
        'promote',
        'verify',
        'rollback',
    ), 'the update runbook')
    assert_phrases(update, (
        'dependabot',
        'renovate',
        'human approval',
        'no auto-deploy',
    ), 'the update runbook gates')
    for heading in (
        '### 1. Detect',
        '### 2. Branch',
        '### 3. Bump the pin',
        '### 4. Compatibility review',
        '### 5. Rebuild',
        '### 6. Test',
        '### 7. Report',
        '### 8. Review and human approval',
        '### 9. Staging',
        '### 10. Promote',
        '### 11. Verify',
        '### 12. Rollback',
    ):
        assert heading in update, (
            f'the update runbook is missing the workflow heading {heading!r}')


def test_update_runbook_names_the_pins_and_inventory():
    update = read_text(UPDATE)
    assert_phrases(update, (
        'ironrdp-v0.17.0',
        'v1.7.0',
        'remote-providers-inventory.md',
        'commit',
        'sha-256',
        'artifact',
    ), 'the update runbook pin record')


def test_staging_runbook_documents_topology_flag_and_fallback():
    staging = read_text(STAGING)
    assert_phrases(staging, (
        'topology',
        'NEXUS_NATIVE_REMOTE_ENABLED',
        'flag rollout',
        'flag off',
        'Guacamole',
        'rollback',
        'approval',
        'staging',
        'maintenance cadence',
    ), 'the staging runbook')


def test_runbooks_record_gateway_operational_prerequisites():
    update = read_text(UPDATE)
    staging = read_text(STAGING)
    pairs = ((update, 'update runbook'), (staging, 'staging runbook'))
    for text, where in pairs:
        assert_phrases(text, (
            'X-Forwarded-Proto',
            'SOCK_SERVER_OPTIONS',
            'revocation',
        ), where)
        assert 'host header' in text.lower(), (
            f'{where} must name the forwarded Host header')


def test_docs_cover_remote_credential_wiring():
    secrets = read_text(SECRETS)
    readme = read_text(README)
    for text, where in ((secrets, 'docs/secrets.md'), (readme, 'README.md')):
        assert_phrases(text, (
            'NEXUS_RDP_CREDENTIALS',
            'NEXUS_VNC_CREDENTIALS',
        ), where)
    assert_phrases(secrets, (
        'host pin',
        'provider_misconfigured',
        'never',
    ), 'the credential inventory')
    assert_phrases(readme, (
        'compose',
        'NEXUS_RDP_CREDENTIALS',
        'release gate',
    ), 'the README deployment note')


def test_compose_and_env_example_wire_the_native_remote_gate():
    compose = read_text(COMPOSE)
    nexus = compose[compose.index('\n  nexus:\n'):compose.index('\n  redis:\n')]
    assert 'NEXUS_NATIVE_REMOTE_ENABLED: ${NEXUS_NATIVE_REMOTE_ENABLED:-0}' in nexus
    for name in ('NEXUS_RDP_CREDENTIALS', 'NEXUS_VNC_CREDENTIALS'):
        # An empty default leaves the handshake path with no credential to
        # consume until an operator provisions it. Docs cannot close the gate.
        assert f'{name}: ${{{name}:-}}' in nexus, (
            f'compose.yaml nexus environment must forward {name} with an empty default')
    env = read_text(ENV_EXAMPLE)
    assert_phrases(env, (
        'NEXUS_NATIVE_REMOTE_ENABLED',
        'NEXUS_RDP_CREDENTIALS',
        'NEXUS_VNC_CREDENTIALS',
    ), '.env.example')
    assert 'NEXUS_NATIVE_REMOTE_ENABLED=0' in env


def test_docs_state_credentials_are_validated_but_not_consumed():
    for path, where in ((SECRETS, 'docs/secrets.md'),
                        (RELEASE_NOTES, 'docs/RELEASE-NOTES.md')):
        text = read_text(path).lower()
        assert 'validated' in text, f'{where} must say the store is validated'
        assert 'not yet wired' in text, (
            f'{where} must say the consuming bridge is not yet wired')


def test_staging_matrix_distinguishes_non_member_from_unprivileged_member():
    staging = read_text(STAGING)
    lowered = staging.lower()
    assert 'non-member' in lowered and '4404' in staging
    assert 'member without read' in lowered and '4403' in staging
    assert '4403 or http 404' not in lowered


def test_release_notes_record_the_hard_release_gate():
    notes = read_text(RELEASE_NOTES)
    assert_phrases(notes, (
        'hard release gate',
        'NEXUS_RDP_CREDENTIALS',
        'NEXUS_VNC_CREDENTIALS',
        'NEXUS_NATIVE_REMOTE_ENABLED',
        'rollback',
    ), 'docs/RELEASE-NOTES.md')


def test_guacamole_migration_gate_is_documented_everywhere():
    for path in (STAGING, README, RELEASE_NOTES, INVENTORY):
        text = read_text(path)
        assert MIGRATION_GATE in text, f'{path} must carry the migration gate'
        assert 'explicit migration decision' in text.lower()


def test_staging_runbook_rolls_back_to_flag_off_and_guacamole_path():
    staging = read_text(STAGING)
    assert_phrases(staging, (
        'flag off',
        'guacamole',
        'rollback',
        'previous image',
        'no auto-deploy',
    ), 'the staging rollback procedure')


# --- final review fix wave (Task 10): docs/deployment-scope corrections ------

def test_staging_csp_row_matches_the_approved_header():
    """Row 1 must not claim the global CSP is 'unchanged'.

    `script-src 'self' 'wasm-unsafe-eval'` is a permanent global widening,
    independent of the native flag, so the row verifies the approved header
    instead of asserting that nothing changed.
    """
    staging = read_text(STAGING)
    assert '| 1 | Global CSP matches the approved header |' in staging
    assert 'Global CSP unchanged' not in staging
    lowered = staging.lower()
    assert "'wasm-unsafe-eval'" in staging
    assert 'whether or not' in lowered and 'nexus_native_remote_enabled' in lowered
    assert 'assessment-approved delta' in lowered


def test_concurrency_ceiling_is_stated_and_row_28_is_bounded():
    """One open session pins one gthread thread: ceiling = workers x threads.

    Row 28 previously asked for 20 concurrent handshakes, which the shipped
    2x4 gthread process model cannot serve. The ceiling lives in both the
    staging runbook and the README, and Gate B must not imply 20 viewers.
    """
    staging = read_text(STAGING)
    readme = read_text(README)
    for text, where in ((staging, 'the staging runbook'), (readme, 'README.md')):
        lowered = text.lower()
        assert 'workers x threads' in lowered, f'{where} must state the ceiling formula'
        assert '8 concurrent' in lowered, f'{where} must state the 8-session ceiling'
        assert 'one thread' in lowered, f'{where} must say a session holds a thread'
    flat = ' '.join(staging.split()).lower()
    assert '20 concurrent handshakes' not in flat
    assert 'not a sign-off for 20 concurrent viewers' in flat
    assert 'up to 8 concurrent handshakes' in flat
    assert 'do not record this row as passing beyond 8 concurrent sessions' in flat


def test_flag_off_rollback_states_the_store_is_still_read():
    """Flag off does not authorise access; it does not stop credential reads.

    The gateway route is registered unconditionally, so an authenticated
    handshake still runs validate_remote_connect -> build_target ->
    load_credentials (read and validated, not consumed).
    """
    update = read_text(UPDATE)
    lowered = update.lower()
    assert 'does not read them' not in lowered
    assert 'does not authorise access' in lowered
    assert 'consumes no credential' in lowered
    assert 'reads and validates the store on' in lowered
    assert 'not wired' in lowered
