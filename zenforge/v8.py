import json
from .productive import MODELS,REVIEWER,MAX_CALLS,MAX_RESERVED

def main():
    print(json.dumps({"models":MODELS,"reviewer":REVIEWER,"max_calls":MAX_CALLS,"max_reserved":MAX_RESERVED,"paid_api_usd":0},indent=2))
if __name__=="__main__": main()
