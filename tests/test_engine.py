import unittest
from sanad.engine import Detector, Event, Kind, Policy
from sanad.scenarios import batch, evaluate
from sanad.service import Service


class DetectorTests(unittest.TestCase):
    def test_demo_expected_outcomes(self):
        results = evaluate()
        self.assertTrue(all(x['expected_critical'] == x['observed_critical'] for x in results))
        self.assertEqual(results[-1]['first_critical_tick'], 2)

    def test_expiry(self):
        d = Detector()
        d.ingest(batch('incident', 1), 1)
        self.assertEqual(d.ingest([], 6), [])

    def test_duplicate_path_not_diversity(self):
        d = Detector()
        a = d.ingest([Event(1, 'a', 'same', Kind.MODIFY) for _ in range(60)], 1)[0]
        self.assertEqual(a.unique_paths, 1)
        self.assertLess(a.score, d.policy.elevated)

    def test_source_separation(self):
        d = Detector()
        a = d.ingest([Event(1, 'same', 'a', Kind.MODIFY), Event(1, 'same', 'b', Kind.MODIFY, source='directory')], 1)
        self.assertEqual(len(a), 2)

    def test_canary_creation_not_signal(self):
        d = Detector()
        a = d.ingest([Event(1, 'a', 'lab', Kind.CREATE, True)], 1)[0]
        self.assertFalse(a.canary)

    def test_limit_and_future(self):
        d = Detector(Policy(max_events=2))
        d.ingest([Event(1, 'a', str(i), Kind.MODIFY) for i in range(3)] + [Event(2, 'a', 'future', Kind.MODIFY)], 1)
        self.assertEqual(len(d.events), 2)
        self.assertEqual(d.dropped, 2)

    def test_backwards_clock_rejected(self):
        d = Detector()
        d.ingest([], 2)
        with self.assertRaises(ValueError):
            d.ingest([], 1)

    def test_nonfinite_invalid(self):
        with self.assertRaises(ValueError):
            Event(float('nan'), 'x', 'x', Kind.CREATE)

    def test_policy_invalid(self):
        with self.assertRaises(ValueError):
            Policy(elevated=80, critical=75)

    def test_score_bounded(self):
        d = Detector()
        a = d.ingest([Event(1, 'a', str(i), Kind.RENAME, True) for i in range(90)], 1)[0]
        self.assertEqual(a.score, 100)
        self.assertEqual(sum(a.contributions.values()), 100)


class ServiceTests(unittest.TestCase):
    def test_containment_only_critical_lab(self):
        s = Service()
        with self.assertRaises(ValueError):
            s.contain()
        s.select('incident')
        s.tick(1)
        s.tick(2)
        s.contain()
        count = s.snapshot()['total']
        s.tick(3)
        self.assertEqual(s.snapshot()['total'], count)
        self.assertTrue(s.snapshot()['contained'])
        s.resume()
        s.tick(4)
        self.assertGreater(s.snapshot()['total'], count)

    def test_incident_dedup(self):
        s = Service()
        s.select('incident')
        for n in range(1, 8): s.tick(n)
        self.assertEqual(s.snapshot()['critical_count'], 1)
        s.select('quiet')
        s.tick(12)
        self.assertEqual(s.snapshot()['assessments'], [])
        self.assertIn('Signal cleared', [x['title'] for x in s.snapshot()['timeline']])

    def test_unknown_scenario(self):
        with self.assertRaises(ValueError): Service().select('malware')
