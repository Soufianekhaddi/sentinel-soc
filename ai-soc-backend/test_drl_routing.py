import unittest
import torch
from drl_routing import HORIZON, baseline, evaluate, features, network, replay, transition


class RoutingTests(unittest.TestCase):
    def test_no_oracle_feature(self):
        self.assertEqual(features((9, 2, 0), 3), features((9, 2, 3), 3))
        self.assertNotEqual(features((None, None, 0), 0), features((0, 0, 0), 0))

    def test_replay_boundaries(self):
        one = replay(3, 2)
        self.assertTrue(torch.equal(one[0], replay(3, 2)[0]))
        self.assertFalse(torch.equal(one[0], replay(4, 2)[0]))
        self.assertEqual(one[-1].nonzero().flatten().tolist(), [HORIZON-1, 2*HORIZON-1])
        self.assertEqual(one[3][one[-1]].abs().sum().item(), 0)
        self.assertGreater(transition(2, 3, 0)[1], transition(2, 0, 0)[1])

    def test_paired_eval(self):
        self.assertEqual(baseline(15, 0), 3)
        report = evaluate(network(), 123, episodes=2)
        self.assertEqual(sum(map(sum, report["counts_rows_rules_columns_dqn"])), 2*HORIZON)
