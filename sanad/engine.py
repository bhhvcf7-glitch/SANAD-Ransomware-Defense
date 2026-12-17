"""Deterministic, explainable scoring for bounded filesystem metadata streams."""
from collections import Counter, deque
from dataclasses import asdict, dataclass
from enum import Enum
from math import isfinite
from typing import Iterable


class Kind(str, Enum):
    CREATE = 'create'
    MODIFY = 'modify'
    REMOVE = 'remove'
    RENAME = 'rename'


@dataclass(frozen=True, slots=True)
class Event:
    timestamp: float
    actor: str
    path: str
    kind: Kind
    canary: bool = False
    source: str = 'synthetic'

    def __post_init__(self):
        if not isfinite(self.timestamp) or self.timestamp < 0:
            raise ValueError('timestamp must be a finite nonnegative number')
        if not self.actor or not self.path or not isinstance(self.kind, Kind):
            raise ValueError('invalid event')
        if self.source not in {'synthetic', 'directory'}:
            raise ValueError('unknown source')


@dataclass(frozen=True, slots=True)
class Policy:
    window: float = 5.0
    rate_target: float = 12.0
    diversity_target: int = 25
    elevated: int = 45
    critical: int = 75
    max_events: int = 5000
    max_actors: int = 128

    def __post_init__(self):
        if (not all(isfinite(x) and x > 0 for x in (self.window, self.rate_target, self.diversity_target))
                or not 0 < self.elevated < self.critical <= 100
                or self.max_events < 1 or self.max_actors < 1):
            raise ValueError('invalid policy')


@dataclass(frozen=True, slots=True)
class Assessment:
    actor: str
    source: str
    score: int
    severity: str
    event_count: int
    rate: float
    unique_paths: int
    destructive_fraction: float
    canary: bool
    contributions: dict
    recommendation: str

    def json(self):
        return asdict(self)


class Detector:
    """Groups by evidence source + actor; never guesses process attribution."""
    def __init__(self, policy=Policy()):
        self.policy = policy
        self.events = deque()
        self.last_time = 0.0
        self.dropped = 0

    def ingest(self, events: Iterable[Event], now: float):
        if not isfinite(now) or now < self.last_time:
            raise ValueError('clock must be monotonic')
        self.last_time = now
        self._expire(now)
        for event in events:
            if not now - self.policy.window < event.timestamp <= now:
                self.dropped += 1
                continue
            self.events.append(event)
            if len(self.events) > self.policy.max_events:
                self.events.popleft()
                self.dropped += 1
        return self.assess(now)

    def _expire(self, now):
        self.events = deque(e for e in self.events if now - self.policy.window < e.timestamp <= now)

    def assess(self, now):
        groups = {}
        for e in self.events:
            if not now - self.policy.window < e.timestamp <= now:
                continue
            key = (e.source, e.actor)
            if key not in groups and len(groups) >= self.policy.max_actors:
                continue
            groups.setdefault(key, []).append(e)
        return sorted((self._score(key, values) for key, values in groups.items()), key=lambda a: (-a.score, a.source, a.actor))

    def _score(self, key, events):
        p = self.policy
        n = len(events)
        unique = len({e.path for e in events})
        rate = n / p.window
        kinds = Counter(e.kind for e in events)
        destructive = (kinds[Kind.REMOVE] + kinds[Kind.RENAME]) / n
        canary = any(e.canary and e.kind != Kind.CREATE for e in events)
        # Saturating independent signal families; not a calibrated probability.
        contributions = {
            'write velocity': round(40 * min(rate / p.rate_target, 1), 2),
            'path diversity': round(30 * min(unique / p.diversity_target, 1), 2),
            'rename / removal ratio': round(15 * destructive * min(unique / 5, 1), 2),
            'decoy change': 15 if canary else 0,
        }
        score = min(100, round(sum(contributions.values())))
        severity = 'critical' if score >= p.critical else 'elevated' if score >= p.elevated else 'normal'
        recommendation = {'normal': 'Continue monitoring.', 'elevated': 'Review activity and verify expected bulk operations.', 'critical': 'Investigate promptly, preserve evidence and follow approved isolation procedure.'}[severity]
        return Assessment(key[1], key[0], score, severity, n, round(rate, 2), unique, round(destructive, 3), canary, contributions, recommendation)
