"""v0.6 local capability probe; integrated API documented separately."""
import argparse
import json
from .coding import runtime_probe
from .model_budget import MAX_CALLS,MAX_INPUT,MAX_OUTPUT,MAX_TOTAL,MAX_SECONDS


def main():
    p=argparse.ArgumentParser(description="ZenForge v0.6 experimental integrated governance")
    p.add_argument("operation",choices=["probe"])
    p.parse_args()
    print(json.dumps({"runtime":runtime_probe(),"local_budget":{"calls":MAX_CALLS,
        "input_per_call":MAX_INPUT,"output_per_call":MAX_OUTPUT,"reserved_total":MAX_TOTAL,
        "seconds_per_call":MAX_SECONDS,"paid_api_usd":0}},indent=2))


if __name__=="__main__":
    main()
