from __future__ import annotations
import argparse
import sys
from .core import ModelError, respond

def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelForge defensive cybersecurity assistant")
    parser.add_argument("question", nargs="*", help="Question or defensive artifact to analyze")
    args = parser.parse_args()
    question = " ".join(args.question).strip() or sys.stdin.read().strip()
    if not question:
        parser.error("provide a question or pipe text on stdin")
    try:
        print(respond(question))
    except ModelError as exc:
        print(f"SentinelForge: {exc}", file=sys.stderr)
        raise SystemExit(2)

if __name__ == "__main__":
    main()
