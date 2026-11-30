import json
from .adaptive import CODER,REVIEWER,MAX_CALLS,MAX_RESERVED,RISKS,ARMS,needs_review

def main():
    print(json.dumps({"coder":CODER,"reviewer":REVIEWER,"max_calls":MAX_CALLS,
        "max_reserved":MAX_RESERVED,"paid_api_usd":0,
        "policy":{task:{arm:needs_review(task,arm) for arm in ARMS} for task in RISKS}},indent=2))

if __name__=="__main__": main()
