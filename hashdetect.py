
"""
HashDetect - Offline hash format identification tool.

Part of the GNS open-source cybersecurity portfolio.
Licensed under the MIT License.
"""

import json
import re
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
SIGNATURE_FILE = BASE_DIR / "signatures" / "hashes.json"


def load_signatures():
    """Load hash signatures and compile their regex patterns."""

    with SIGNATURE_FILE.open("r", encoding="utf-8") as file:
        signatures = json.load(file)

    for signature in signatures:
        signature["compiled_pattern"] = re.compile(
            signature["pattern"]
        )

    return signatures


def identify_hash(hash_value, signatures):
    """Return all possible matching hash formats."""

    hash_value = hash_value.strip()
    matches = []

    if not hash_value:
        return matches

    for signature in signatures:
        if signature["compiled_pattern"].fullmatch(hash_value):
            matches.append({
                "name": signature["name"],
                "category": signature["category"],
                "confidence": signature["confidence"],
                "hashcat": signature["hashcat"],
                "john": signature["john"]
            })

    return matches


if __name__ == "__main__":
    signatures = load_signatures()

    hash_value = input("Enter hash: ")
    results = identify_hash(hash_value, signatures)

    if results:
        print("\nPossible hash formats:\n")

        for result in results:
            print(f"Name: {result['name']}")
            print(f"Category: {result['category']}")
            print(f"Confidence: {result['confidence']}")
            print(f"Hashcat mode: {result['hashcat']}")
            print(f"John format: {result['john']}")
            print("-" * 30)

    else:
        print("\nNo matching hash formats found.")
