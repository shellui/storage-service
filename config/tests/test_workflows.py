"""CI workflow pins: third-party actions use a commit SHA, and gitleaks checks a digest."""

from __future__ import annotations

import re
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

_USES = re.compile(r'^\s*-?\s*uses:\s*(\S+)')
_SHA = re.compile(r'^[^@\s]+@[0-9a-f]{40}$')
# Digest of gitleaks_8.28.0_linux_x64.tar.gz published with the v8.28.0 checksums file.
_GITLEAKS_SHA256 = 'a65b5253807a68ac0cafa4414031fd740aeb55f54fb7e55f386acb52e6a840eb'


def action_uses_violations(text: str) -> list[str]:
    """Lines whose ``uses:`` value is not a 40-character commit SHA.

    Local actions (``./…``) are allowed. A trailing ``# v1.2.3`` comment is ignored.
    """
    violations = []
    for lineno, line in enumerate(text.splitlines(), 1):
        code = line.split('#', 1)[0]
        match = _USES.search(code)
        if not match:
            continue
        ref = match.group(1).strip('\'"')
        if ref.startswith('./'):
            continue
        if not _SHA.fullmatch(ref):
            violations.append(f'{lineno}: {ref}')
    return violations


class WorkflowPinTests(SimpleTestCase):
    def test_workflows_pin_actions_to_commit_shas(self):
        root = Path(settings.BASE_DIR) / '.github' / 'workflows'
        violations = []
        for path in sorted(root.glob('*.yml')):
            violations.extend(
                f'{path.name}:{item}' for item in action_uses_violations(path.read_text())
            )
        self.assertEqual(violations, [])

    def test_floating_major_tag_is_rejected(self):
        sample = '        uses: actions/checkout@v7\n'
        self.assertEqual(action_uses_violations(sample), ['1: actions/checkout@v7'])

    def test_gitleaks_step_checks_tarball_digest(self):
        text = (Path(settings.BASE_DIR) / '.github' / 'workflows' / 'ci.yml').read_text()
        self.assertIn('sha256sum -c -', text)
        self.assertIn(_GITLEAKS_SHA256, text)
