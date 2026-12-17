"""No file encryption or destructive operations. Synthetic metadata events only."""
import random
from .engine import Event, Kind

SCENARIOS = ('quiet', 'office', 'backup', 'incident')


def batch(name, second, rng=None):
    if name not in SCENARIOS:
        raise ValueError('unknown scenario')
    rng = rng or random.Random(7 + int(second))
    actor = f'lab-{name}'
    count = {'quiet': 0, 'office': 3, 'backup': 10, 'incident': 22}[name]
    kinds = {'quiet': (), 'office': (Kind.MODIFY,), 'backup': (Kind.CREATE,), 'incident': (Kind.MODIFY, Kind.RENAME, Kind.REMOVE)}[name]
    events = []
    for i in range(count):
        decoy = name == 'incident' and i == 0
        path = 'lab/SANAD_DECOY.txt' if decoy else f'lab/document-{int(second)*100+i if name != "office" else i}.txt'
        kind = Kind.MODIFY if decoy else rng.choice(kinds)
        events.append(Event(second, actor, path, kind, decoy))
    return events


def evaluate():
    from .engine import Detector
    results = []
    for scenario in ('office', 'backup', 'incident'):
        detector = Detector()
        peak = 0
        first = None
        for tick in range(1, 11):
            assessments = detector.ingest(batch(scenario, tick), tick)
            peak = max(peak, assessments[0].score if assessments else 0)
            if first is None and assessments and assessments[0].severity == 'critical':
                first = tick
        results.append({'scenario': scenario, 'peak_score': peak, 'first_critical_tick': first, 'expected_critical': scenario == 'incident', 'observed_critical': first is not None})
    return results
