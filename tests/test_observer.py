from pathlib import Path
import tempfile
import unittest
from sanad.observer import DirectoryObserver
from sanad.engine import Kind


class ObserverTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_metadata_changes(self):
        p = self.root/'test.txt'
        p.write_text('a')
        observer = DirectoryObserver(self.root)
        self.assertEqual(observer.scan(1), [])
        p.write_text('longer')
        result = observer.scan(2)
        self.assertEqual(result[0].kind, Kind.MODIFY)
        self.assertEqual(result[0].actor, 'unattributed-directory')
        p.unlink()
        self.assertEqual(observer.scan(3)[0].kind, Kind.REMOVE)
        p.write_text('new')
        self.assertEqual(observer.scan(4)[0].kind, Kind.CREATE)

    def test_rename(self):
        p = self.root/'SANAD_DECOY.txt'
        p.write_text('decoy')
        observer = DirectoryObserver(self.root)
        observer.scan(1)
        p.rename(self.root/'renamed.txt')
        result = observer.scan(2)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].kind, Kind.RENAME)
        self.assertTrue(result[0].canary)

    def test_incomplete_scan_no_deletions(self):
        p = self.root/'old.txt'
        p.write_text('old')
        observer = DirectoryObserver(self.root, limit=1)
        observer.scan(1)
        q = self.root/'new.txt'
        q.write_text('new')
        self.assertEqual(observer.scan(2), [])
        self.assertTrue(observer.health.startswith('degraded'))
        q.unlink()
        self.assertEqual(observer.scan(3), [])

    def test_symlink_not_followed(self):
        p = self.root/'link'
        with tempfile.TemporaryDirectory() as outside:
            try:
                p.symlink_to(outside, target_is_directory=True)
            except OSError:
                self.skipTest('symlinks unavailable')
            observer = DirectoryObserver(self.root)
            observer.scan(1)
            Path(outside, 'new').write_text('outside')
            self.assertEqual(observer.scan(2), [])
