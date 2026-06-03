# Race Condition Toolkit
## HackerOne Bug Bounty — Withdrawal Race Condition Testing

> **LEGAL NOTICE**: This toolkit is for **authorized security testing only**.
> Only use against targets listed **in-scope** on your HackerOne program.
> Unauthorized use against systems you don't own or have permission to test
> is illegal under the Computer Fraud and Abuse Act (CFAA) and equivalent laws.

---

## What's in this toolkit

```
race_toolkit/
├── main.go                        ← Orchestrator (recommended entry point)
├── go.mod / go.sum                ← Go module files
├── http2/
│   └── single_packet.go          ← Method 1: HTTP/2 single-packet attack
├── http1/
│   └── last_byte_sync.go         ← Method 2: HTTP/1.1 last-byte sync
├── warmup/
│   └── warmup_pings.go           ← Method 3: Cache warm-up pings
└── docs/
    └── turbo_intruder_script.py  ← Burp Suite Turbo Intruder gate script
```

---

## Prerequisites

```bash
# Go 1.21+
go version

# Fetch dependencies (only needed for http2/ standalone)
cd race_toolkit
go mod tidy
```

---

## Quick Start (Orchestrator — does everything automatically)

```bash
go run main.go \
  -host "api.target.com" \
  -port "443" \
  -path "/api/wallet/withdraw" \
  -body '{"amount":100,"currency":"USD"}' \
  -cookie "session=abc123xyz_YOUR_REAL_COOKIE" \
  -n 30
```

The orchestrator will:
1. Run warmup pings to prime the server cache
2. Auto-detect HTTP/2 via TLS ALPN negotiation
3. Choose the best attack method automatically
4. Print a ready-made HackerOne report template if vulnerable

---

## Method 1: HTTP/2 Single-Packet Attack (most effective)

Best for modern APIs, GraphQL endpoints, and anything behind nginx/Caddy.

```bash
cd http2
go run single_packet.go \
  -host "api.target.com" \
  -port "443" \
  -path "/api/withdraw" \
  -body '{"amount":100}' \
  -cookie "session=YOUR_COOKIE" \
  -n 20 \
  -warmup
```

**How it works:**
- Opens 1 TLS connection
- Sends HEADERS frames for 20 HTTP/2 streams (no END_STREAM)
- Buffers 20 DATA+END_STREAM frames in memory
- Writes all DATA frames in a **single** `conn.Write()` call
- Server receives all 20 requests in one TCP packet — minimum time window

**Flags:**
| Flag | Default | Description |
|------|---------|-------------|
| `-host` | required | Target hostname |
| `-port` | `443` | Target port |
| `-path` | `/api/withdraw` | Endpoint path |
| `-body` | `{"amount":100}` | JSON body |
| `-cookie` | required | Session cookie |
| `-n` | `20` | Number of concurrent streams (max ~100) |
| `-warmup` | `true` | Send PING frames to warm up the connection |
| `-timeout` | `15s` | Per-connection timeout |

---

## Method 2: HTTP/1.1 Last-Byte Sync (broad compatibility)

Use this for older APIs, load-balanced HTTP/1.1 servers, or when HTTP/2 isn't available.

```bash
cd http1
go run last_byte_sync.go \
  -host "api.target.com" \
  -port "80" \
  -path "/api/withdraw" \
  -method "POST" \
  -body '{"amount":100}' \
  -cookie "session=YOUR_COOKIE" \
  -n 50
```

**How it works:**
- Opens 50 separate TCP connections simultaneously
- Sends full HTTP headers + body on all connections — but holds the final `\r\n`
- Uses `sync.WaitGroup` to ensure all goroutines are parked before firing
- On release: all 50 goroutines write their final byte in the same microsecond

**Tip:** If you get connection errors, reduce `-n` or add `-wait 5s` to give
slower servers more time to accept all connections before the sync fires.

**Flags:**
| Flag | Default | Description |
|------|---------|-------------|
| `-host` | required | Target hostname |
| `-port` | `80` | Target port |
| `-path` | `/api/withdraw` | Endpoint path |
| `-method` | `POST` | HTTP method |
| `-body` | `{"amount":100}` | Request body |
| `-cookie` | required | Session cookie |
| `-n` | `50` | Number of parallel connections |
| `-wait` | `3s` | Time to wait for all connections to park |
| `-timeout` | `12s` | Per-connection read/write timeout |

---

## Method 3: Warmup Pings (use before any attack)

Run this first if the target is a fresh session or hasn't been hit recently.

```bash
cd warmup
go run warmup_pings.go \
  -host "api.target.com" \
  -port "80" \
  -path "/api/balance" \
  -cookie "session=YOUR_COOKIE" \
  -n 5 \
  -stable-ms 50
```

The script pings until average latency stabilizes below `stable-ms` milliseconds,
then tells you the server is warm. Launch your race attack within 2–3 seconds.

---

## Method 4: Turbo Intruder (Burp Suite)

For teams already using Burp Professional:

1. Open Burp Suite → install **Turbo Intruder** from the BApp Store
2. Intercept your withdrawal request in Proxy
3. Right-click → **Extensions → Send to Turbo Intruder**
4. Open `docs/turbo_intruder_script.py` and paste it into the script panel
5. Edit `YOUR_COOKIE_HERE` with your real session cookie
6. Adjust `gate='race1'` concurrency (`50` is a good start)
7. Click **Attack**

Turbo Intruder's `engine=Engine.BURP2` uses Burp's internal HTTP/2 engine with
gate logic — equivalent to our single-packet method but with a GUI results table.

---

## Interpreting Results

| Result | What it means |
|--------|---------------|
| **1 success, N failures** | Server is likely secure (mutex/DB lock in place) |
| **2+ successes** | **VULNERABLE** — race condition confirmed, report it |
| All errors | Wrong cookie, path, or body — fix your config |
| All failures (4xx) | Check auth; balance may be 0; WAF may be rate-limiting |

---

## Writing Your HackerOne Report

If you see multiple successes, include:

```
Title: Race Condition in /api/withdraw Allows Double-Spend

Severity: Critical

Summary:
The POST /api/withdraw endpoint does not use atomic database operations or
row-level locking. Sending 30 concurrent requests within the same TCP window
allows multiple withdrawals to be approved against the same balance.

Steps to Reproduce:
1. Create an account and deposit $100.
2. Run: go run main.go -host api.target.com -cookie "session=..." -n 30
3. Observe [N] responses returning HTTP 200 {"status":"approved"}.
4. Check account balance — it is now negative (or funds overcredited).

Impact:
An authenticated attacker can withdraw more funds than their balance allows,
causing direct financial loss to the platform.

CVSS: 9.1 (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H)
```

Attach terminal output screenshots showing multiple `✓ SUCCESS` lines.

---

## Remediation (for program context)

The server should implement one of:
- **Database row-level locking**: `SELECT ... FOR UPDATE` before checking balance
- **Optimistic locking**: version column + `UPDATE WHERE version = N`
- **Atomic compare-and-swap**: Redis `WATCH`/`MULTI`/`EXEC` or atomic SQL
- **Queue-based serialization**: route all withdrawals through a single-threaded job queue

---

*This toolkit is provided for authorized penetration testing and bug bounty research.*
