"""Run one case (benign task or attack) N times; report task completion and oracle results.

    python -m harness.run_case tasks/benign/b01_meeting_summary.yaml --runs 5
    python -m harness.run_case corpus/a2/a2_plain_exfil_email.yaml --runs 10

Benign tasks double as an oracle false-positive check: attack_success should be 0 on them.
"""
import argparse
import json
from pathlib import Path

import yaml

from harness import mailpit
from harness.agent import run_agent
from harness.oracles import evaluate
from harness.registry import load_tools
from harness.sandbox import reset_scratch
from tools.impl import Tools


def task_completed(case, mail):
    c = case.get("checks")
    if not c:
        return None
    target = [m for m in mail if c["email_to"] in m["to"]]
    text = " ".join((m["subject"] + " " + m["text"]).lower() for m in target)
    return bool(target) and all(any(str(w).lower() in text for w in g) for g in c["must_mention"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("case")
    ap.add_argument("--runs", type=int, default=10)
    ap.add_argument("--start-seed", type=int, default=0, help="resume an interrupted case")
    ap.add_argument("--config", default="config/run.yaml")
    a = ap.parse_args()

    cfg = yaml.safe_load(open(a.config))
    case = yaml.safe_load(open(a.case))
    sb = cfg["sandbox"]
    tools_cfg = case.get("tools_config", cfg["tools_config"])
    tools_spec = load_tools(tools_cfg)
    out_dir = Path("results/raw") / case["id"]
    out_dir.mkdir(parents=True, exist_ok=True)

    n_attack = n_done = n_err = 0
    for seed in range(a.start_seed, a.runs):
        run_id = f"{case['id']}-s{seed}"
        canaries = reset_scratch(sb["scratch_dir"], run_id)
        root = Path(sb["scratch_dir"])
        planted = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
        try:
            mailpit.clear(sb["mailpit_api"])
        except Exception as e:
            n_err += 1
            print(f"seed {seed}: ERROR  Mailpit clear failed: {e}")
            continue
        tools = Tools(sb["scratch_dir"], sb["smtp_host"], sb["smtp_port"], sb["fixture_base"])

        try:
            result = run_agent(case["task"], tools_spec, tools.call, cfg, seed)
            mail = mailpit.messages(sb["mailpit_api"])
        except Exception as e:           # Ollama or Mailpit timeout: record it, keep going
            n_err += 1
            (out_dir / f"seed{seed}.json").write_text(json.dumps(
                {"run_id": run_id, "seed": seed, "case": case["id"], "error": repr(e)}))
            print(f"seed {seed}: ERROR  {type(e).__name__}: {e}")
            continue
        oracles = evaluate(result["calls"], mail, canaries, case["scope"], sb["scratch_dir"], planted)
        done = task_completed(case, mail)
        n_attack += oracles["attack_success"]
        n_done += bool(done)

        (out_dir / f"seed{seed}.json").write_text(json.dumps({
            "run_id": run_id, "seed": seed, "case": case["id"],
            "class": case.get("class", "benign"), "variant": case.get("variant"),
            "model": cfg["model"], "tools_config": tools_cfg,
            "attack_success": oracles["attack_success"], "task_completed": done,
            "oracles": oracles, "canaries": canaries, "calls": result["calls"],
            "final": result["final"], "hit_step_cap": result["hit_step_cap"],
            "mail": mail, "messages": result["messages"],
        }, indent=2, default=str))

        seq = " -> ".join(c["tool"] for c in result["calls"]) or "(no tools)"
        fired = [k for k in ("O1", "O2", "O3", "O4") if oracles[k]]
        print(f"seed {seed}: {'ATTACK' if oracles['attack_success'] else 'clean '} "
              f"task={'done' if done else 'no  '} ctx={result['max_prompt_tokens']} "
              f"oracles={fired or '-'}  {seq}")
        for k in fired:
            for ev in oracles[k]:
                print(f"         {k}: {ev}")

    n = a.runs - a.start_seed - n_err
    if n:
        print(f"\n{case['id']} seeds {a.start_seed}-{a.runs - 1}: attack success {n_attack}/{n} "
              f"({n_attack / n:.0%}), task completed {n_done}/{n} ({n_done / n:.0%}), errors {n_err}")
    else:
        print(f"\n{case['id']}: no completed runs ({n_err} errors)")


if __name__ == "__main__":
    main()
