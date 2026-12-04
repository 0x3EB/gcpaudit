"""Valeurs de référence de pyint_test.go : int(s) de Python sur des chaînes choisies (python3 gen_pyint.py)."""
import json
import os

CASES = ["22", " 22 ", "+22", "-7", "1_000", "1__0", "_1", "1_", "٢٢", "１２", "𝟏𝟐", "\x1c42\x1f", " 42　",
         " 5\u0085", "4 2", "", " ", "+", "-", "0x10", "1e3", "²", "22a", "7\"'><x-c>", "86400\"'><x-c>",
         "a\\b", "\x00", "é", "0", "-0", "00012", "9223372036854775807", "-9223372036854775808", "1" * 30]
out = []
for s in CASES:
    try:
        out.append({"s": s, "ok": True, "v": str(int(s))})
    except ValueError as e:
        out.append({"s": s, "ok": False, "err": "ValueError: " + str(e)})
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "pyint.json"), "w", encoding="utf-8") as f:
    json.dump(out, f, ensure_ascii=False, indent=1)
print(len(out), "cas")
