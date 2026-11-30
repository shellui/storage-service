"""tools/healthcheck.py worker-mode marker."""

import importlib.util
import tempfile
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase


def _load_healthcheck():
    path = Path(settings.BASE_DIR) / 'tools' / 'healthcheck.py'
    spec = importlib.util.spec_from_file_location('tools_healthcheck', path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class HealthcheckWorkerModeTests(SimpleTestCase):
    def setUp(self):
        self.module = _load_healthcheck()
        self.marker = Path(tempfile.mkdtemp()) / 'storage-worker-mode'
        self.module.WORKER_MODE_MARKER = str(self.marker)

    def tearDown(self):
        if self.marker.exists():
            self.marker.unlink()
        if self.marker.parent.exists():
            self.marker.parent.rmdir()

    def test_marker_file_is_worker_mode(self):
        self.assertFalse(self.module._is_worker_mode())
        self.marker.write_text('')
        self.assertTrue(self.module._is_worker_mode())

    def test_main_passes_when_the_marker_is_present(self):
        self.marker.write_text('')
        self.assertEqual(self.module.main(), 0)
