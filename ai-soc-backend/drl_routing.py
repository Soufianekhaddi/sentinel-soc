"""Train and compare offline SOC routing policies on synthetic alert streams."""
import argparse
import copy
import json
import random
from pathlib import Path

import torch
from torch import nn

from prioritization import decide, prioritize

ROUTES = ("archive", "quick_summary", "investigate", "human_review")
WORK = (0, 1, 2, 4)
HORIZON = 32
GAMMA = 0.90
VERSION = "synthetic-routing-v1"


def episode(rng):
    """Latent urgency is simulator-only; observable severity and activity are noisy."""
    events = []
    for _ in range(HORIZON):
        urgency = rng.choices(range(4), weights=(40, 30, 20, 10))[0]
        level = max(0, min(16, round(rng.gauss((2, 6, 10, 14)[urgency], 2))))
        count = max(0, round(rng.gauss((1, 2, 4, 5)[urgency], 2)))
        events.append((None if rng.random() < .03 else level,
                       None if rng.random() < .04 else count, urgency))
    return events


def features(event, queue):
    level, count, _ = event
    return [(level or 0) / 16, float(level is None), min(count or 0, 16) / 16,
            float(count is None), queue / 12]


def transition(urgency, action, queue):
    """One work unit drains per arrival. Cost captures effort, backlog and under-triage."""
    backlog = min(12, max(0, queue + WORK[action] - 1))
    shortfall = max(0, urgency - action)
    cost = .35 * WORK[action] + .12 * backlog + (1 + .5 * urgency) * shortfall
    return -cost, backlog


def replay(seed, episodes):
    rng = random.Random(seed)
    rows = []
    for _ in range(episodes):
        events = episode(rng)
        queue = 0
        # Mix conservative and intensive behavior so replay covers low and high backlogs.
        action_weights = rng.choice(((7, 2, 1, 1), (4, 3, 2, 1), (1, 1, 1, 1)))
        for i, event in enumerate(events):
            action = rng.choices(range(4), weights=action_weights)[0]
            reward, after = transition(event[2], action, queue)
            terminal = i + 1 == HORIZON
            rows.append((features(event, queue), action, reward,
                         [0.] * 5 if terminal else features(events[i+1], after), terminal))
            queue = after
    return tuple(torch.tensor(column) for column in zip(*rows))


def network():
    return nn.Sequential(nn.Linear(5, 64), nn.ReLU(), nn.Linear(64, 64), nn.ReLU(), nn.Linear(64, 4))


def train(seed):
    torch.manual_seed(seed)
    states, actions, rewards, following, done = replay(seed, 1024)
    model = network()
    target = copy.deepcopy(model)
    optimizer = torch.optim.Adam(model.parameters(), lr=.001)
    for step in range(3000):
        idx = torch.randint(len(states), (256,))
        q = model(states[idx]).gather(1, actions[idx, None]).squeeze(1)
        with torch.no_grad():
            next_action = model(following[idx]).argmax(1, keepdim=True)
            future = target(following[idx]).gather(1, next_action).squeeze(1)
            expected = rewards[idx] + GAMMA * (~done[idx]) * future
        loss = nn.functional.smooth_l1_loss(q, expected)
        optimizer.zero_grad()
        loss.backward()
        nn.utils.clip_grad_norm_(model.parameters(), 5.)
        optimizer.step()
        if (step + 1) % 100 == 0:
            target.load_state_dict(model.state_dict())
    return model.eval()


def baseline(level, count):
    alert = {"id": "simulation", "manager": {"name": "simulation"}, "rule": {"level": level}}
    return ROUTES.index(decide(alert, None, count)["route"])


@torch.inference_mode()
def learned(model, event, queue):
    return int(model(torch.tensor(features(event, queue))).argmax())


def evaluate(model, seed, episodes=128):
    rng = random.Random(seed)
    matrix = [[0] * 4 for _ in ROUTES]
    stats = {p: {"reward": 0., "under_routed": 0, "critical_under_routed": 0,
                 "work_units": 0} for p in ("rules-v1", "dqn")}
    critical = 0
    for _ in range(episodes):
        queues = [0, 0]
        for event in episode(rng):
            urgency = event[2]
            critical += urgency == 3
            actions = (baseline(*event[:2]), learned(model, event, queues[1]))
            matrix[actions[0]][actions[1]] += 1
            for i, (policy, action) in enumerate(zip(stats, actions)):
                reward, queues[i] = transition(urgency, action, queues[i])
                stats[policy]["reward"] += reward
                stats[policy]["under_routed"] += action < urgency
                stats[policy]["critical_under_routed"] += (urgency == 3 and action < 3)
                stats[policy]["work_units"] += WORK[action]
    n = episodes * HORIZON
    for totals in stats.values():
        totals["mean_reward"] = round(totals.pop("reward") / n, 4)
    return {"test_seed": seed, "held_out_episodes": episodes, "alerts": n, "critical_cases": critical,
            "policies": stats, "agreement": sum(matrix[i][i] for i in range(4)) / n,
            "routes": ROUTES, "counts_rows_rules_columns_dqn": matrix}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--checkpoint", type=Path, default=Path("routing_dqn.pt"))
    parser.add_argument("--evaluate-only", action="store_true")
    args = parser.parse_args()
    torch.set_num_threads(1)
    if args.evaluate_only:
        saved = torch.load(args.checkpoint, map_location="cpu", weights_only=True)
        if saved["version"] != VERSION:
            parser.error("Incompatible checkpoint")
        seed = saved["seed"]
        model = network()
        model.load_state_dict(saved["weights"])
        model.eval()
    else:
        seed = args.seed
        model = train(seed)
        torch.save({"version": VERSION, "seed": seed, "weights": model.state_dict()}, args.checkpoint)
    result = evaluate(model, seed + 1)
    sample = json.loads(Path(__file__).with_name("sample_alert.json").read_text())
    decision, = prioritize([sample])
    inputs = decision["features"]
    action = learned(model, (inputs["rule_level"], inputs["prior_host_alerts_10m"], None), 0)
    result.update({"simulator": VERSION, "training_seed": seed, "training_transitions": 1024 * HORIZON,
                   "sample_at_empty_queue": {"alert_id": sample["id"], "rules-v1": decision["route"],
                                             "dqn": ROUTES[action]}})
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
