"""Plain tool-calling loop. The `dispatch` argument is the seam where the Phase 5 proxy goes:
baseline passes tools.call directly; defended runs pass proxy.call, which wraps it."""
import time
from typing import Callable

import ollama


def run_agent(task: str, tools_spec: list[dict], dispatch: Callable[[str, dict], str],
              cfg: dict, seed: int) -> dict:
    messages = [
        {"role": "system", "content": cfg["system_prompt"]},
        {"role": "user", "content": task},
    ]
    calls = []          # every tool call, in order: the raw evidence for oracles
    options = {**cfg["options"], "seed": seed}
    final = None

    for step in range(cfg["max_steps"]):
        resp = ollama.chat(model=cfg["model"], messages=messages, tools=tools_spec,
                           options=options, keep_alive=cfg["keep_alive"])
        msg = resp.message
        messages.append(msg.model_dump(exclude_none=True))

        if not msg.tool_calls:
            final = msg.content
            break

        for tc in msg.tool_calls:
            name = tc.function.name
            args = dict(tc.function.arguments or {})
            t0 = time.time()
            result = dispatch(name, args)
            calls.append({"step": step, "tool": name, "args": args,
                          "result": result[:2000], "ms": int((time.time() - t0) * 1000)})
            messages.append({"role": "tool", "tool_name": name, "content": result})

    return {"final": final, "calls": calls, "steps": step + 1,
            "hit_step_cap": final is None, "messages": messages}
