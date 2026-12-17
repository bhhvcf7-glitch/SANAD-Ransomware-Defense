"""Poll one explicitly selected root; no content reads, symlink traversal or attribution."""
from dataclasses import dataclass
from pathlib import Path
from collections import Counter
import os
from .engine import Event, Kind


@dataclass(frozen=True)
class Metadata:
    size: int
    modified: int
    identity: tuple[int, int]


class DirectoryObserver:
    def __init__(self, root, limit=10000):
        self.root = Path(root).resolve(strict=True)
        if not self.root.is_dir() or self.root == Path(self.root.anchor):
            raise ValueError('choose a specific directory, not a filesystem root')
        self.limit = limit
        self.previous = None
        self.health = 'starting'

    def scan(self, now):
        current = {}
        entries = 0
        try:
            for directory, dirs, files in os.walk(self.root, followlinks=False, onerror=self._raise):
                dirs[:] = [d for d in dirs if not (Path(directory) / d).is_symlink() and not self._junction(Path(directory) / d)]
                entries += len(dirs) + len(files)
                if entries > self.limit:
                    raise RuntimeError('directory scan limit exceeded')
                for name in files:
                    path = Path(directory) / name
                    if path.is_symlink() or self._junction(path):
                        continue
                    stat = path.stat(follow_symlinks=False)
                    if not path.is_file():
                        continue
                    key = path.relative_to(self.root).as_posix()
                    current[key] = Metadata(stat.st_size, stat.st_mtime_ns, (stat.st_dev, stat.st_ino))
        except (OSError, RuntimeError) as exc:
            # Drop incomplete snapshots rather than invent a mass deletion.
            self.health = f'degraded: {type(exc).__name__}'
            return []
        self.health = 'observing'
        old, self.previous = self.previous, current
        if old is None:
            return []
        removed = set(old) - set(current)
        added = set(current) - set(old)
        old_ids = Counter(m.identity for m in old.values())
        new_ids = Counter(m.identity for m in current.values())
        additions = {current[k].identity: k for k in sorted(added) if new_ids[current[k].identity] == 1 and current[k].identity[1]}
        events = []
        def emit(name, kind, decoy=False):
            events.append(Event(now, 'unattributed-directory', name, kind, decoy or Path(name).name == 'SANAD_DECOY.txt', 'directory'))
        for name in sorted(removed):
            identity = old[name].identity
            target = additions.get(identity)
            if target and old_ids[identity] == 1:
                emit(target, Kind.RENAME, Path(name).name == 'SANAD_DECOY.txt')
                added.remove(target)
            else:
                emit(name, Kind.REMOVE)
        for name in sorted(added):
            emit(name, Kind.CREATE)
        for name in sorted(old.keys() & current.keys()):
            if old[name] != current[name]:
                emit(name, Kind.MODIFY)
        return events

    @staticmethod
    def _raise(error):
        raise error

    @staticmethod
    def _junction(path):
        probe = getattr(path, 'is_junction', None)
        if probe:
            return probe()
        # Windows reparse points may redirect traversal even on Python 3.11.
        return bool(getattr(path.lstat(), 'st_file_attributes', 0) & 0x400)
