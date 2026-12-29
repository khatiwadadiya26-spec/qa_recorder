#!/usr/bin/env python3
# entry point - run this one.
#
#   python3 run.py --selftest
#   python3 run.py --url https://your-staging-host.example.com --allow-host your-staging-host.example.com
#   python3 run.py --active
from qa_recorder.cli import main

if __name__ == "__main__":
    main()
