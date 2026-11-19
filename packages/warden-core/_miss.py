import json
d = json.load(open("coverage.json"))
for k, v in d["files"].items():
    name = k.split("\\")[-1]
    if name.endswith(".py"):
        miss = v["summary"].get("missing_lines")
        if isinstance(miss, list):
            print(f"{name}: {miss}")
