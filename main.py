"""Detect possible DNS spoofing from a DNS answer log.

Usage: python3 main.py sample.csv
CSV columns: query_id,domain,resolved_ip,expected_ip,ttl_seconds,
response_ms. A query is SPOOFED when the resolved IP differs from
the expected IP, SUSPICIOUS when the TTL is below 60 seconds, and
OK otherwise. A domain that resolves to more than one distinct IP
in the log is reported as having inconsistent answers.
"""
import argparse, csv, sys

def detect(rows):
    results = []
    skipped = 0
    seen_ips = {}
    for row in rows:
        try:
            query = row["query_id"].strip()
            domain = row["domain"].strip().lower()
            resolved = row["resolved_ip"].strip()
            expected = row["expected_ip"].strip()
            ttl = int(row["ttl_seconds"])
            response_ms = float(row["response_ms"])
            if not query or not domain or not resolved or not expected:
                raise ValueError("missing field")
        except (KeyError, AttributeError, ValueError, TypeError):
            skipped += 1
            continue
        seen_ips.setdefault(domain, set()).add(resolved)
        if resolved != expected:
            verdict = "SPOOFED"
            detail = f"resolved to {resolved}, expected {expected}"
        elif ttl < 60:
            verdict = "SUSPICIOUS"
            detail = f"TTL {ttl}s is below 60s"
        else:
            verdict = "OK"
            detail = f"resolved to {resolved} (TTL {ttl}s, {response_ms:.0f}ms)"
        results.append({"query": query, "domain": domain, "verdict": verdict,
                        "detail": detail})
    inconsistent = sorted(d for d, ips in seen_ips.items() if len(ips) > 1)
    return results, inconsistent, skipped

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path")
    args = parser.parse_args(argv)
    with open(args.path, newline="", encoding="utf-8") as f:
        results, inconsistent, skipped = detect(list(csv.DictReader(f)))
    for r in results:
        print(f"{r['query']}: {r['verdict']} - {r['domain']} {r['detail']}")
    if inconsistent:
        print(f"{len(inconsistent)} domain(s) with inconsistent answers: "
              f"{', '.join(inconsistent)}")
    counts = {v: sum(1 for r in results if r["verdict"] == v)
              for v in ("SPOOFED", "SUSPICIOUS", "OK")}
    print(f"{counts['SPOOFED']} spoofed, {counts['SUSPICIOUS']} suspicious, "
          f"{counts['OK']} ok out of {len(results)} query result(s).")
    if skipped:
        print(f"Skipped {skipped} invalid row(s).")
    return 0

if __name__ == "__main__":
    sys.exit(main())
