"""Thread-safe local SOC state with a bounded incident and evidence timeline."""
from collections import deque
from threading import RLock
from time import monotonic, time
from datetime import datetime, timezone
from .engine import Detector
from .scenarios import SCENARIOS, batch


class Service:
    def __init__(self, observer=None):
        self.lock = RLock()
        self.observer = observer
        self.detector = Detector()
        self.scenario = 'quiet'
        self.paused = False
        self.history = deque(maxlen=90)
        self.timeline = deque(maxlen=200)
        self.recent = deque(maxlen=50)
        self.total = 0
        self.critical_count = 0
        self.current = []
        self.previous = {}
        self.start = monotonic()

    def log(self, title, detail, severity='normal'):
        self.timeline.appendleft({'at': datetime.now(timezone.utc).isoformat(timespec='seconds'), 'title': title, 'detail': detail, 'severity': severity})

    def select(self, scenario):
        if scenario not in SCENARIOS:
            raise ValueError('unknown scenario')
        with self.lock:
            self.scenario = scenario
            self.paused = False
            self.log('Scenario selected', f'Synthetic replay: {scenario}')

    def contain(self):
        with self.lock:
            if self.scenario != 'incident' or not any(a.source == 'synthetic' and a.actor == 'lab-incident' and a.severity == 'critical' for a in self.current):
                raise ValueError('containment requires an active critical synthetic incident')
            self.paused = True
            self.log('Lab containment applied', 'Synthetic incident producer paused; no operating-system process was suspended.', 'critical')

    def resume(self):
        with self.lock:
            if not self.paused:
                raise ValueError('lab is not paused')
            self.paused = False
            self.log('Lab replay resumed', 'Synthetic incident events are enabled again.', 'elevated')

    def tick(self, now=None):
        with self.lock:
            now = monotonic() if now is None else now
            events = [] if self.paused else batch(self.scenario, now)
            if self.observer:
                events.extend(self.observer.scan(now))
            self.current = self.detector.ingest(events, now)
            self.total += len(events)
            for e in events:
                # Avoid displaying raw paths from observed directories; local metadata only.
                self.recent.appendleft({'time': round(now - self.start, 2), 'actor': e.actor, 'source': e.source, 'kind': e.kind.value, 'object': e.path if e.source == 'synthetic' else '[local path withheld]', 'canary': e.canary})
            flags = {}
            for a in self.current:
                key = (a.source, a.actor)
                flags[key] = a.severity
                if a.severity != 'normal' and self.previous.get(key) != a.severity:
                    self.log(f'{a.severity.title()} signal', f'{a.actor} · score {a.score}/100 · {a.source}', a.severity)
                    if a.severity == 'critical':
                        self.critical_count += 1
            for key, status in self.previous.items():
                if status != 'normal' and flags.get(key, 'normal') == 'normal':
                    self.log('Signal cleared', f'{key[1]} · rolling window returned to normal')
            self.previous = flags
            self.history.append({'seconds': max(0, round(now - self.start, 2)), 'score': max((a.score for a in self.current), default=0), 'events': len(events)})

    def snapshot(self):
        with self.lock:
            return {'mode': 'directory + synthetic lab' if self.observer else 'synthetic lab only', 'observer': self.observer.health if self.observer else 'not configured', 'scenario': self.scenario, 'contained': self.paused, 'total': self.total, 'critical_count': self.critical_count, 'dropped_events': self.detector.dropped, 'assessments': [a.json() for a in self.current], 'history': list(self.history), 'timeline': list(self.timeline), 'recent': list(self.recent), 'generated_at': time(), 'limits': {'window_seconds': self.detector.policy.window, 'critical_threshold': self.detector.policy.critical, 'bounded_events': self.detector.policy.max_events}}
