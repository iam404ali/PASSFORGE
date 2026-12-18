import argparse
import hashlib
import json
import math
import re
import secrets
import shutil
import sys
from datetime import datetime
from pathlib import Path

SCRIPT_NAME = "PASSFORGE"
VERSION = "1.0"
WATERMARK = "by iam404ali"

FALLBACK_WORDS = (
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
    "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
    "acoustic", "acquire", "across", "act", "action", "actor", "actress", "actual",
    "adapt", "add", "addict", "address", "adjust", "admit", "adult", "advance",
    "advice", "aerobic", "affair", "afford", "afraid", "again", "age", "agent",
    "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album",
)


def term_cols() -> int:
    try:
        return max(44, shutil.get_terminal_size((80, 24)).columns)
    except Exception:
        return 80


def print_banner():
    cols = min(64, term_cols())
    inner = cols - 2
    print(f"+{'=' * inner}+")
    print(f"|{f'{SCRIPT_NAME} v{VERSION}'.center(inner)}|")
    print(f"|{WATERMARK.center(inner)}|")
    print(f"+{'=' * inner}+")


def load_bip39_backend():
    try:
        from mnemonic import Mnemonic  # type: ignore
        return Mnemonic("english")
    except Exception:
        return None


def generate_phrase(words_count: int = 12) -> tuple[str, str]:
    mn = load_bip39_backend()
    if mn is not None:
        strength = 128 if words_count == 12 else 256
        return mn.generate(strength=strength), "bip39-verified"
    phrase = " ".join(secrets.choice(FALLBACK_WORDS) for _ in range(words_count))
    return phrase, "fallback-sample-only"


def estimate_passphrase_strength(passphrase: str) -> dict:
    if not passphrase:
        return {"rating": "NONE", "entropy_bits": 0.0, "notes": ["No extra passphrase set"]}

    charset = 0
    if re.search(r"[a-z]", passphrase):
        charset += 26
    if re.search(r"[A-Z]", passphrase):
        charset += 26
    if re.search(r"[0-9]", passphrase):
        charset += 10
    if re.search(r"[^a-zA-Z0-9]", passphrase):
        charset += 32

    entropy = round(len(passphrase) * math.log2(max(1, charset)), 1)
    notes = []
    if len(passphrase) < 12:
        notes.append("Use 12+ characters")
    if charset < 62:
        notes.append("Mix upper/lower/digits/symbols")
    if passphrase.lower() in {"password", "123456", "qwerty", "admin"}:
        notes.append("Avoid common words")

    rating = "STRONG" if entropy >= 70 and not notes else ("MEDIUM" if entropy >= 45 else "WEAK")
    return {"rating": "STRONG" if rating == "STRONG" else rating, "entropy_bits": entropy, "notes": notes}


def check_mnemonic(phrase: str, passphrase: str = "") -> dict:
    tokens = [t.strip().lower() for t in phrase.strip().split() if t.strip()]
    mn = load_bip39_backend()
    valid_count = len(tokens) in (12, 15, 18, 21, 24)

    if mn is not None:
        checksum_ok = mn.check(" ".join(tokens))
        seed_hex = mn.to_seed(" ".join(tokens), passphrase=passphrase).hex() if checksum_ok else None
        seed_fp = hashlib.sha256(bytes.fromhex(seed_hex)).hexdigest()[:16] if seed_hex else None
        backend = "mnemonic-lib"
    else:
        checksum_ok = False
        seed_fp = hashlib.sha256(" ".join(tokens).encode("utf-8")).hexdigest()[:16] if tokens else None
        backend = "format-only (install 'mnemonic' for checksum)"

    return {
        "word_count": len(tokens),
        "valid_word_count": valid_count,
        "checksum_valid": checksum_ok,
        "backend": backend,
        "fingerprint": seed_fp,
        "passphrase_audit": estimate_passphrase_strength(passphrase),
    }


def main():
    p = argparse.ArgumentParser(description=f"{SCRIPT_NAME} v{VERSION} ({WATERMARK})")
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("gen", help="Generate offline recovery phrase")
    g.add_argument("--words", type=int, choices=[12, 24], default=12)
    g.add_argument("--passphrase", default="", help="Optional extra BIP-39 passphrase")
    g.add_argument("--save", help="Save audit JSON (never stores raw secret unless --include-phrase)")
    g.add_argument("--include-phrase", action="store_true")

    c = sub.add_parser("check", help="Validate mnemonic word count/checksum & passphrase")
    c.add_argument("--phrase", required=True, help="Mnemonic words in quotes")
    c.add_argument("--passphrase", default="")

    args = p.parse_args()
    print_banner()

    if args.cmd == "gen":
        phrase, mode = generate_phrase(args.words)
        audit = check_mnemonic(phrase, args.passphrase)
        print(f"[+] Mode        : {mode}")
        print(f"[+] Phrase      : {phrase}")
        print(f"[+] Checksum OK : {audit['checksum_valid']} | FP: {audit['fingerprint']}")
        print(f"[+] Passphrase  : {audit['passphrase_audit']}")
        if args.save:
            payload = {
                "watermark": WATERMARK,
                "generated_at": datetime.now().isoformat(timespec="seconds"),
                "mode": mode,
                "audit": audit,
            }
            if args.include_phrase:
                payload["phrase"] = phrase
            out = Path(args.save).expanduser()
            out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            print(f"[+] Saved audit : {out}")

    elif args.cmd == "check":
        audit = check_mnemonic(args.phrase, args.passphrase)
        print(json.dumps({"watermark": WATERMARK, **audit}, indent=2))
        if not audit["checksum_valid"] and "mnemonic-lib" in audit["backend"]:
            sys.exit(1)


if __name__ == "__main__":
    main()
