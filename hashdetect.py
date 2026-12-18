
"""
HashDetect - Offline hash format identification tool.

Part of the GNS open-source cybersecurity portfolio.
Licensed under the MIT License.
"""

import json
import re
import hashlib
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
def verify_hash(hash_value, plaintext):
    """Verify a hash against known plaintext."""

    algorithms = ["md5", "sha1", "sha256", "sha512"]
    verified = []

    for algorithm in algorithms:
        generated = hashlib.new(
            algorithm, plaintext.encode("utf-8")
        ).hexdigest()

        if generated.lower() == hash_value.strip().lower():
            verified.append(algorithm)

    return verified
def dictionary_lookup(hash_value, wordlist=None):
    """Test words from the local test dictionary."""

    wordlist = Path(wordlist) if wordlist else BASE_DIR / "wordlists" / "test.txt"

    with wordlist.open("r", encoding="utf-8") as file:
        for line in file:
            word = line.rstrip("\r\n")

            if not word:
                continue

            verified = verify_hash(hash_value, word)

            if verified:
                return word, verified

    return None, []
if __name__ == "__main__":
    signatures = load_signatures()

    hash_value = input("Enter hash: ").strip()
    results = identify_hash(hash_value, signatures)

    if results:
        print("\nChecking local dictionary...")
        wordlist = input("Enter dictionary path (press Enter for default): ").strip()
        word, verified = dictionary_lookup(hash_value, wordlist)

        if verified:
            print("\nVerified match found!")
            print(f"Plaintext: {word}")

            for algorithm in verified:
                for result in results:
                    name = result["name"].lower().replace("-", "")

                    if name == algorithm:
                        print(f"Algorithm: {result['name']}")
                        print("Confidence: Verified")
                        print(f"Hashcat mode: {result['hashcat']}")
                        print(f"John format: {result['john']}")

        else:
            print("\nNo verified match found.")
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