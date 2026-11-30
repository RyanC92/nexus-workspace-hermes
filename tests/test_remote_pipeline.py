"""Upstream supply-chain pipeline checks (Task 8).

Static checks for the pinned remote-provider inputs: the inventory and
machine-readable lock agree with the application constants, the monitoring
config is monitor-only, CI carries an SBOM and a license scan, the viewer
JavaScript parses, the viewer pin comes from the server-rendered host page,
and the credential pin parser has exactly one implementation.

Network checks (git ls-remote) skip when git or the network is unavailable;
they are a freshness alarm, not a build dependency.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / 'docs' / 'upstream' / 'remote-providers-inventory.md'
PIN_LOCK = ROOT / 'docs' / 'upstream' / 'remote-providers.lock.json'
CI = ROOT / '.github' / 'workflows' / 'ci.yml'
DEPENDABOT = ROOT / '.github' / 'dependabot.yml'
RENOVATE = ROOT / 'renovate.json'
MAIN = ROOT / 'app' / 'main.py'
RDP_VIEWER = ROOT / 'app' / 'static' / 'js' / 'remote' / 'ironrdp-viewer.js'
VNC_VIEWER = ROOT / 'app' / 'static' / 'js' / 'remote' / 'novnc-viewer.js'
TEMPLATE = ROOT / 'app' / 'templates' / 'workspace.html'
CONFTEST = ROOT / 'tests' / 'conftest.py'

FULL_SHA = re.compile(r'^[0-9a-f]{40}$')
SHA256 = re.compile(r'^[0-9a-f]{64}$')
PIN_RE = re.compile(r"^(IRONRDP_PIN|NOVNC_PIN) = '([^']+)'$", re.M)

IRONRDP_SHA = '11a0810cfbbabd8b8023875a05e3041216d4b01b'
NOVNC_SHA = '63107bd06d9e1f6136ff21aeda8cd62cbf0d433e'


def read_text(path):
    return Path(path).read_text(encoding='utf-8')


def read_inventory(path=INVENTORY):
    """Map package name to its pinned version (the plan's read_inventory)."""
    return {name: row['pin']
            for name, row in read_inventory_rows(path).items()}


def read_inventory_rows(path=INVENTORY):
    """Parse the package rows of the inventory table.

    Row shape: | package | pin | commit SHA | license | patch-isolation note |
    """
    rows = {}
    header_seen = False
    for line in read_text(path).splitlines():
        if not line.startswith('|'):
            continue
        cells = [cell.strip() for cell in line.strip('|').split('|')]
        if not cells or set(cells[0]) <= set('-: '):
            continue
        first = cells[0].lstrip('*').lower()
        if first.startswith('package'):
            header_seen = True
            continue
        for name in ('ironrdp', 'novnc'):
            if name in first and len(cells) >= 5:
                rows[name] = {
                    'pin': cells[1].strip('* \u0060'),
                    'commit': cells[2].strip('* \u0060'),
                    'license': cells[3],
                    'patch': cells[4],
                }
    assert header_seen, 'inventory table header not found'
    return rows


def lockfile_has_hashes_for(packages, path=PIN_LOCK):
    """True when every package carries a full commit and artifact hashes."""
    data = json.loads(read_text(path))
    entries = data.get('packages') or {}
    for name in packages:
        entry = entries.get(name)
        if not entry:
            return False
        if not FULL_SHA.match(str(entry.get('commit', ''))):
            return False
        artifacts = entry.get('artifacts') or {}
        if not artifacts:
            return False
        for digest in artifacts.values():
            if not SHA256.match(str(digest)):
                return False
    return True


def test_pins_match_inventory_and_lockfile():
    inv = read_inventory()
    rows = read_inventory_rows()
    pins = dict(PIN_RE.findall(read_text(MAIN)))

    assert pins['IRONRDP_PIN'] == inv['ironrdp'] == 'ironrdp-v0.17.0'
    assert pins['NOVNC_PIN'] == inv['novnc'] == 'v1.7.0'
    assert rows['ironrdp']['commit'] == IRONRDP_SHA
    assert rows['novnc']['commit'] == NOVNC_SHA
    assert lockfile_has_hashes_for(['ironrdp', 'novnc']) is True

    lock = json.loads(read_text(PIN_LOCK))
    assert lock['packages']['ironrdp']['pin'] == pins['IRONRDP_PIN']
    assert lock['packages']['novnc']['pin'] == pins['NOVNC_PIN']


def test_no_auto_merge_or_deploy_in_pipeline():
    ci = read_text(CI)
    assert 'auto-merge' not in ci and 'auto_merge' not in ci
    assert 'auto-deploy' not in ci and 'auto_deploy' not in ci
    assert 'sbom' in ci and 'license' in ci.lower()

    renovate = json.loads(read_text(RENOVATE))
    assert renovate.get('automerge') is False
    assert 'automerge' not in json.dumps(renovate.get('packageRules', []))
    assert ':automerge' not in json.dumps(renovate.get('extends', []))

    dependabot = read_text(DEPENDABOT)
    assert 'automerge' not in dependabot.lower()
    assert 'auto-merge' not in dependabot.lower()


def test_monitors_cover_both_upstream_providers():
    dependabot = read_text(DEPENDABOT)
    renovate = read_text(RENOVATE)
    assert 'Devolutions/IronRDP' in renovate
    assert 'novnc/noVNC' in renovate
    assert 'pip' in dependabot
    assert 'github-actions' in dependabot
    assert 'docker' in dependabot
    assert 'codex' not in (dependabot + renovate + read_text(CI)).lower()


def test_sbom_and_license_scan_jobs_exist():
    ci = read_text(CI)
    assert re.search(r'^  sbom:', ci, re.M)
    assert re.search(r'^  license-scan:', ci, re.M)
    assert 'cyclonedx' in ci.lower()
    # Pinned actions only: never a moving branch.
    for ref in re.findall(r'uses:\s*([^\s#]+)', ci):
        assert not ref.endswith(('@main', '@master', '@latest')), ref


def test_inventory_records_licenses_toolchain_and_patch_isolation():
    inventory = read_text(INVENTORY)
    assert 'Apache-2.0' in inventory
    assert 'MPL-2.0' in inventory
    # Toolchain pinned separately from the Rust tag (Task 1/6 lesson).
    assert '26.13.0' in inventory
    assert '11.20.0' in inventory
    assert '0.13.1' in inventory
    assert '1.89.0' in inventory
    # npm ci + lockfile hashes, not npm install.
    assert 'npm ci' in inventory
    assert '1bde8e4e81a1fdc5c3b0f242876c25b95429c9348056999b8f7296e40f4b8d84' in inventory
    assert '299b8ed46c3323f356924aa7fb1c6d068110a4087afeda69c03c4901259d2088' in inventory
    assert 'a8bad0b2554823e566d83c69e4cbdb79be37dfc8bae7323cbbd5c17b45a3abed' in inventory
    # Patches live outside upstream dirs and carry a pointer here.
    assert 'patch' in inventory.lower()
    assert 'never' in inventory.lower()


def test_pinned_tags_still_resolve_to_the_recorded_commits():
    git = shutil.which('git')
    if not git:
        pytest.skip('git is unavailable in this environment')

    def resolve(repo, tag):
        try:
            out = subprocess.run(
                [git, 'ls-remote', '--tags', repo,
                 'refs/tags/%s*' % tag],
                capture_output=True, text=True, timeout=45, check=True)
        except (subprocess.SubprocessError, OSError) as exc:
            pytest.skip('upstream unreachable: %s' % exc)
        lines = [line.split() for line in out.stdout.splitlines() if line.strip()]
        peeled = [sha for sha, ref in lines if ref.endswith('^{}')]
        return peeled[0] if peeled else (lines[0][0] if lines else '')

    assert resolve('https://github.com/Devolutions/IronRDP.git',
                   'ironrdp-v0.17.0') == IRONRDP_SHA
    assert resolve('https://github.com/novnc/noVNC.git',
                   'v1.7.0') == NOVNC_SHA


def test_vendored_viewer_javascript_parses():
    node = shutil.which('node')
    if not node:
        pytest.skip('node is unavailable in this environment')
    for path in (RDP_VIEWER, VNC_VIEWER):
        result = subprocess.run([node, '--check', str(path)],
                                capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, '%s: %s' % (path, result.stderr)


def test_viewer_pin_comes_from_the_host_page_data_attribute():
    template = read_text(TEMPLATE)
    assert 'data-ironrdp-pin="{{ ironrdp_pin }}"' in template
    assert 'data-novnc-pin="{{ novnc_pin }}"' in template

    rdp = read_text(RDP_VIEWER)
    vnc = read_text(VNC_VIEWER)
    # The pin is read from the host page's data attribute (via the shared
    # constant), and validation lives in remote-viewer-core.js.
    assert "getAttribute(PIN_ATTRIBUTE)" in rdp
    assert "getAttribute(PIN_ATTRIBUTE)" in vnc
    core = read_text(ROOT / 'app' / 'static' / 'js' / 'remote' / 'remote-viewer-core.js')
    assert 'PIN_PATTERN' in core
    assert '..' in core


def test_credential_pin_parser_has_a_single_implementation():
    shared = ROOT / 'app' / 'providers' / 'credentials.py'
    assert shared.exists()
    shared_source = read_text(shared)
    assert 'def parse_credential_entry(' in shared_source
    assert 'allow_unpinned_env' in shared_source

    for name in ('rdp.py', 'vnc.py'):
        source = read_text(ROOT / 'app' / 'providers' / name)
        assert 'from .credentials import' in source
        assert 'def _parse_credentials(' not in source
        assert 'def _normalise_host(' not in source
        assert 'pin_host' not in source


def test_host_page_invariant_assertions_have_one_definition():
    conftest = read_text(CONFTEST)
    assert 'def strict_template' in conftest
    for name in ('test_remote_rdp.py', 'test_remote_vnc.py'):
        source = read_text(ROOT / 'tests' / name)
        assert 'strict_template' in source
        # The inline-only-script regex now lives in the shared helper only.
        assert r'<script(?![^>]*\bsrc=)' not in source


IRONRDP_ASSETS = ROOT / 'app' / 'static' / 'ironrdp'


def test_vendored_ironrdp_assets_present_and_parse():
    node = shutil.which('node')
    if not node:
        pytest.skip('node is unavailable in this environment')
    for name in ('iron-remote-desktop.js', 'iron-remote-desktop-rdp.js'):
        path = IRONRDP_ASSETS / name
        assert path.is_file(), f'missing vendored asset {name}'
        result = subprocess.run([node, '--check', str(path)],
                                capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, '%s: %s' % (path, result.stderr)
    assert (IRONRDP_ASSETS / 'LICENSE-APACHE').is_file()
    assert (IRONRDP_ASSETS / 'LICENSE-MIT').is_file()
