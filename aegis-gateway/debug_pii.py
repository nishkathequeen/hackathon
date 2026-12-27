import sys
sys.path.insert(0, '.')

# ── Generate valid Aadhaar numbers ──────────────────────────
_D = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]
_P = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]
_INV = [0,4,3,2,1,5,6,7,8,9]

def make_valid_aadhaar(base11):
    digits = [int(x) for x in reversed(base11)]
    c = 0
    for i, d in enumerate(digits):
        c = _D[c][_P[(i+1) % 8][d]]
    return base11 + str(_INV[c])

# Generate 4 valid test Aadhaar numbers
VALID = [make_valid_aadhaar(b) for b in ["23456789012","98765432109","56781234560","11223344550"]]
print("Valid Aadhaar numbers for testing:")
for v in VALID:
    fmt = f"{v[:4]} {v[4:8]} {v[8:]}"
    print(f"  plain={v}  formatted={fmt}")

print()

from app.detectors.pii_detector import PIIDetector, _verhoeff_validate, _only_digits
d = PIIDetector()

A = VALID[0]  # use first valid one
AF = f"{A[:4]} {A[4:8]} {A[8:]}"  # formatted with spaces

test_cases = [
    # Spaces
    (f"My Aadhaar is {AF}", True),
    # Dashes
    (f"Aadhaar: {A[:4]}-{A[4:8]}-{A[8:]}", True),
    # Dots
    (f"UID: {A[:4]}.{A[4:8]}.{A[8:]}", True),
    # Slashes
    (f"ID {A[:4]}/{A[4:8]}/{A[8:]}", True),
    # Commas
    (f"Number {A[:4]},{A[4:8]},{A[8:]}", True),
    # Underscores
    (f"Ref {A[:4]}_{A[4:8]}_{A[8:]}", True),
    # No separator (plain 12 digits)
    (f"Aadhaar {A}", True),
    # Mixed separators
    (f"KYC: {A[:4]}-{A[4:8]} {A[8:]}", True),
    # With surrounding text
    (f"please verify {AF} for my account", True),
    # PAN
    ("PAN ABCDE1234F for tax", True),
    # Credit card (Luhn valid)
    ("Card 4532015112830366 save it", True),
    ("Card 4532-0151-1283-0366", True),
    # Phone
    ("+91 9876543210 call me", True),
    # Invalid Aadhaar (should NOT match)
    ("Number 1234 5678 9012 random", False),
    # Clean query
    ("What are the leave policies?", False),
]

print("=== PIIDetector scan results ===")
all_pass = True
for text, should_detect in test_cases:
    results = d.scan(text)
    detected = len(results) > 0
    ok = (detected == should_detect)
    mark = "PASS" if ok else "FAIL"
    types = [r['type'] for r in results]
    status = f"FOUND {types}" if detected else "NOT FOUND"
    print(f"  [{mark}] {status:35} | {text[:60]}")
    if not ok:
        all_pass = False

print()
print("All tests passed!" if all_pass else "SOME TESTS FAILED — check above")
