package main

// ============================================================
//  Method 3: Warm-Up Pings
//  ─────────────────────────────────────────────────────────
//  Servers often have cold caches, sleeping DB connection
//  pools, or JIT compilation delays on the first request.
//  Sending a few "dummy" requests first ensures the attack
//  hits the server at peak throughput — not during a slow
//  cold-start where DB latency would serialize the requests.
//
//  USE THIS BEFORE running single_packet.go or last_byte_sync.go
//  on a fresh session / endpoint you haven't hit recently.
//
//  HOW IT WORKS:
//    1. Sends N lightweight GET (or HEAD) requests to the same host.
//    2. Measures round-trip latency; waits until it stabilizes.
//    3. Signals "ready" — the attacker then immediately fires the
//       actual race condition script while the server is warm.
//
//  LEGAL NOTICE: Authorized targets only.
// ============================================================

import (
	"bufio"
	"flag"
	"fmt"
	"net"
	"strings"
	"time"
)

var (
	host        = flag.String("host", "target.com", "Target hostname")
	port        = flag.String("port", "80", "Target port")
	warmupPath  = flag.String("path", "/api/balance", "Warmup endpoint (low-cost GET)")
	cookie      = flag.String("cookie", "session=YOUR_COOKIE", "Session cookie")
	numPings    = flag.Int("n", 5, "Number of warmup pings to send")
	stableMs    = flag.Int("stable-ms", 50, "Target latency (ms) considered 'warm'")
	maxAttempts = flag.Int("max", 20, "Max warmup attempts before giving up")
)

func main() {
	flag.Parse()

	fmt.Println("=============================================================")
	fmt.Println("  Warm-Up Pings — Server Cache Primer")
	fmt.Println("=============================================================")
	fmt.Printf("  Target  : http://%s:%s%s\n", *host, *port, *warmupPath)
	fmt.Printf("  Pings   : %d (target stable latency: <%dms)\n", *numPings, *stableMs)
	fmt.Println("  REMINDER: Authorized targets only.\n")

	addr := net.JoinHostPort(*host, *port)

	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\n"+
			"Host: %s\r\n"+
			"Cookie: %s\r\n"+
			"Connection: close\r\n"+
			"\r\n",
		*warmupPath, *host, *cookie,
	)

	var latencies []float64
	attempt := 0

	for attempt < *maxAttempts {
		attempt++

		conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			fmt.Printf("  [ping %02d] DIAL ERROR: %v\n", attempt, err)
			continue
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))

		start := time.Now()
		fmt.Fprint(conn, req)
		status := readStatus(conn)
		elapsed := float64(time.Since(start).Milliseconds())
		conn.Close()

		latencies = append(latencies, elapsed)
		avg := average(latencies)

		fmt.Printf("  [ping %02d] %s | %.0fms | avg=%.0fms\n",
			attempt, status, elapsed, avg)

		// Stop if we have enough pings and latency is stable
		if len(latencies) >= *numPings && avg < float64(*stableMs) {
			fmt.Println("\n[+] Server is WARM and latency is stable!")
			fmt.Println("[+] Launch your race condition script NOW for best results.")
			fmt.Printf("    Recommended: within the next 2–3 seconds.\n")
			printStats(latencies)
			return
		}

		time.Sleep(150 * time.Millisecond) // small gap between pings
	}

	fmt.Println("\n[!] Max attempts reached. Server may be slow or behind a cache.")
	fmt.Printf("    Average latency: %.0fms\n", average(latencies))
	fmt.Println("    Consider trying anyway — race windows can still exist at higher latency.")
	printStats(latencies)
}

func readStatus(conn net.Conn) string {
	scanner := bufio.NewScanner(conn)
	if scanner.Scan() {
		line := scanner.Text()
		if idx := strings.Index(line, " "); idx >= 0 {
			return strings.TrimSpace(line[idx:])
		}
		return line
	}
	return "no response"
}

func average(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	sum := 0.0
	for _, v := range vals {
		sum += v
	}
	return sum / float64(len(vals))
}

func printStats(latencies []float64) {
	if len(latencies) == 0 {
		return
	}
	min, max := latencies[0], latencies[0]
	for _, v := range latencies {
		if v < min {
			min = v
		}
		if v > max {
			max = v
		}
	}
	fmt.Println("\n  Latency stats:")
	fmt.Printf("    min=%.0fms  max=%.0fms  avg=%.0fms  samples=%d\n",
		min, max, average(latencies), len(latencies))
}
