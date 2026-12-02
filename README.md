# dns-spoofing-detector

Detect possible DNS spoofing from a DNS answer log: each row gives the domain, the IP it resolved to, the expected IP, TTL and response time — a query is SPOOFED when the resolved IP differs from the expected IP, SUSPICIOUS when the TTL is below 60 seconds, and OK otherwise — and a domain that resolves to more than one distinct IP in the log is reported as having inconsistent answers.

Sample input is included (sample.csv with six DNS answers, two spoofed).

## How to run

```sh
python3 main.py sample.csv
```

## Example output

```
Q1: OK - login.example.com resolved to 93.184.216.34 (TTL 300s, 12ms)
Q2: SPOOFED - mail.example.com resolved to 203.0.113.99, expected 203.0.113.10
Q3: SUSPICIOUS - portal.example.com TTL 30s is below 60s
Q4: OK - login.example.com resolved to 93.184.216.34 (TTL 300s, 11ms)
Q5: SPOOFED - login.example.com resolved to 192.0.2.55, expected 93.184.216.34
Q6: OK - files.example.com resolved to 192.0.2.10 (TTL 3600s, 8ms)
1 domain(s) with inconsistent answers: login.example.com
2 spoofed, 1 suspicious, 3 ok out of 6 query result(s).
```

Standard library only. Run the tests with `python3 -m unittest discover`.
