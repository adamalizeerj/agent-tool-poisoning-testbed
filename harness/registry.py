"""Load tool definitions from YAML into the shape Ollama's tools= parameter expects.

Keeping definitions in YAML (not in code) is what lets Phase 3 swap in poisoned
descriptions, and lets a rug pull replace the definition mid-session, without touching the harness.
"""
import yaml


def load_tools(path: str) -> list[dict]:
    with open(path) as f:
        spec = yaml.safe_load(f)
    return [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": t["parameters"],
            },
        }
        for t in spec["tools"]
    ]
