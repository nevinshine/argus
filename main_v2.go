//go:build v2

package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go bpf_v2 ../kern/hyperion_v2.c -- -I../common

// --- Request / Response Types ---

type BindingReq struct {
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	Ifindex  uint32 `json:"ifindex"`
	BaseTier uint8  `json:"base_tier"`
}

type PortPolicyReq struct {
	Port uint16 `json:"port"`
	Tier uint8  `json:"tier"`
}

type SubnetPolicyReq struct {
	Subnet    string `json:"subnet"`    // e.g. "10.0.0.0"
	Prefixlen uint32 `json:"prefixlen"` // e.g. 24
	Tier      uint8  `json:"tier"`
}

type BucketConfigReq struct {
	Tier            uint32 `json:"tier"`
	RateBytesPerSec uint64 `json:"rate_bytes_per_sec"`
	Capacity        uint64 `json:"capacity"`
}

type StatsRespV2 struct {
	Passed  uint64 `json:"passed"`
	Dropped uint64 `json:"dropped"`
	Mode    uint32 `json:"mode"`
}

// --- C struct mirrors for eBPF map values ---

// Must match struct identity_binding in hyperion_v2.c
type identityBinding struct {
	ExpectedMAC [6]uint8
	_           [2]uint8 // padding for alignment
	Ifindex     uint32
	BaseTier    uint8
	_           [3]uint8 // padding
}

// Must match struct bucket_state in hyperion_v2.c
type bucketState struct {
	Tokens          int64
	LastUpdate      uint64
	RateBytesPerSec uint64
	Capacity        uint64
}

// Must match struct lpm_ip_key in hyperion_v2.c
type lpmIPKey struct {
	Prefixlen uint32
	Addr      [4]uint8
}

var API_TOKEN_V2 string

func init() {
	API_TOKEN_V2 = os.Getenv("ARGUS_API_TOKEN")
	if API_TOKEN_V2 == "" {
		API_TOKEN_V2 = "argus-auth-token-123"
	}
}

func authMiddlewareV2(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		enableCorsV2(&w)
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}

		authHeader := r.Header.Get("Authorization")
		cookie, _ := r.Cookie("argus_session")

		isAuthenticated := false
		if cookie != nil && cookie.Value == API_TOKEN_V2 {
			isAuthenticated = true
		} else if authHeader == "Bearer "+API_TOKEN_V2 {
			isAuthenticated = true
		}

		if !isAuthenticated {
			http.Error(w, `{"error": "Unauthorized Access"}`, http.StatusUnauthorized)
			return
		}

		next.ServeHTTP(w, r)
	}
}

func main() {
	ifaceName := flag.String("iface", "wlp1s0", "Interface to attach XDP")
	flag.Parse()

	fmt.Println("[+] Booting Argus v2 Flow-Aware Scheduler...")

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal(err)
	}

	objs := bpf_v2Objects{}
	if err := loadBpf_v2Objects(&objs, nil); err != nil {
		log.Fatalf("[-] Load BPF v2 failed: %v", err)
	}
	defer objs.Close()

	iface, err := net.InterfaceByName(*ifaceName)
	if err != nil {
		log.Fatalf("[-] Interface %s not found", *ifaceName)
	}

	l, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.HyperionFilterV2,
		Interface: iface.Index,
	})
	if err != nil {
		log.Fatalf("[-] XDP Attach failed: %v", err)
	}
	defer l.Close()

	fmt.Printf("[+] Argus v2 XDP attached to %s\n", *ifaceName)

	// --- Initialize Default Token Buckets ---
	initTokenBuckets(&objs)

	// --- Start Adaptive Load Feedback Loop ---
	go adaptiveLoadLoop(&objs)

	// --- REST API SETUP ---

	// Enable Emergency Mode
	http.HandleFunc("/api/triage/enable", authMiddlewareV2(func(w http.ResponseWriter, r *http.Request) {
		objs.TriageMode.Update(uint32(0), uint32(1), 0)
		json.NewEncoder(w).Encode(map[string]string{"status": "Emergency Mode ACTIVATED"})
		fmt.Println("[!] EMERGENCY MODE ACTIVATED — Triage scheduler is live.")
	}))

	// Disable Emergency Mode
	http.HandleFunc("/api/triage/disable", authMiddlewareV2(func(w http.ResponseWriter, r *http.Request) {
		objs.TriageMode.Update(uint32(0), uint32(0), 0)
		json.NewEncoder(w).Encode(map[string]string{"status": "Normal Mode Restored"})
		fmt.Println("[+] Normal Mode Restored.")
	}))

	// Register VIP Identity Binding (Anti-Spoofing)
	http.HandleFunc("/api/binding", authMiddlewareV2(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "OPTIONS" {
			return
		}
		var req BindingReq
		json.NewDecoder(r.Body).Decode(&req)

		ipInt := ip2intV2(req.IP)
		if ipInt == 0 {
			http.Error(w, `{"error": "Invalid IP"}`, http.StatusBadRequest)
			return
		}

		mac, err := net.ParseMAC(req.MAC)
		if err != nil || len(mac) != 6 {
			http.Error(w, `{"error": "Invalid MAC"}`, http.StatusBadRequest)
			return
		}

		binding := identityBinding{
			Ifindex:  req.Ifindex,
			BaseTier: req.BaseTier,
		}
		copy(binding.ExpectedMAC[:], mac)

		if err := objs.BindingMap.Update(ipInt, binding, 0); err != nil {
			http.Error(w, fmt.Sprintf(`{"error": "%v"}`, err), http.StatusInternalServerError)
			return
		}

		fmt.Printf("[+] Bound VIP: %s (MAC: %s, IF: %d, Tier: %d)\n", req.IP, req.MAC, req.Ifindex, req.BaseTier)
		json.NewEncoder(w).Encode(map[string]string{"status": "bound", "ip": req.IP})
	}))

	// Set Port-Level QoS Policy
	http.HandleFunc("/api/policy/port", authMiddlewareV2(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "OPTIONS" {
			return
		}
		var req PortPolicyReq
		json.NewDecoder(r.Body).Decode(&req)

		if err := objs.PortPolicyMap.Update(req.Port, req.Tier, 0); err != nil {
			http.Error(w, fmt.Sprintf(`{"error": "%v"}`, err), http.StatusInternalServerError)
			return
		}

		fmt.Printf("[+] Port Policy: port %d → Tier %d\n", req.Port, req.Tier)
		json.NewEncoder(w).Encode(map[string]string{"status": "set"})
	}))

	// Set Subnet-Level QoS Policy (LPM)
	http.HandleFunc("/api/policy/subnet", authMiddlewareV2(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "OPTIONS" {
			return
		}
		var req SubnetPolicyReq
		json.NewDecoder(r.Body).Decode(&req)

		ip := net.ParseIP(req.Subnet).To4()
		if ip == nil {
			http.Error(w, `{"error": "Invalid subnet IP"}`, http.StatusBadRequest)
			return
		}

		key := lpmIPKey{Prefixlen: req.Prefixlen}
		copy(key.Addr[:], ip)
		if err := objs.SubnetPolicyMap.Update(key, req.Tier, 0); err != nil {
			http.Error(w, fmt.Sprintf(`{"error": "%v"}`, err), http.StatusInternalServerError)
			return
		}

		fmt.Printf("[+] Subnet Policy: %s/%d → Tier %d\n", req.Subnet, req.Prefixlen, req.Tier)
		json.NewEncoder(w).Encode(map[string]string{"status": "set"})
	}))

	// Configure Token Bucket for a Tier
	http.HandleFunc("/api/policy/bucket", authMiddlewareV2(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "OPTIONS" {
			return
		}
		var req BucketConfigReq
		json.NewDecoder(r.Body).Decode(&req)

		if req.Tier > 3 {
			http.Error(w, `{"error": "Tier must be 0-3"}`, http.StatusBadRequest)
			return
		}

		bucket := bucketState{
			Tokens:          int64(req.Capacity), // Start full
			LastUpdate:      0,                   // Will be set on first packet
			RateBytesPerSec: req.RateBytesPerSec,
			Capacity:        req.Capacity,
		}
		// PERCPU maps require a slice — one value per CPU core
		numCPU := runtime.NumCPU()
		perCPUBucket := make([]bucketState, numCPU)
		for c := 0; c < numCPU; c++ {
			perCPUBucket[c] = bucket
		}
		if err := objs.TokenBucketMap.Update(req.Tier, perCPUBucket, 0); err != nil {
			http.Error(w, fmt.Sprintf(`{"error": "%v"}`, err), http.StatusInternalServerError)
			return
		}

		fmt.Printf("[+] Bucket Config: Tier %d → %d B/s, Cap: %d B\n", req.Tier, req.RateBytesPerSec, req.Capacity)
		json.NewEncoder(w).Encode(map[string]string{"status": "configured"})
	}))

	// Secure Login Endpoint
	http.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		enableCorsV2(&w)
		if r.Method == "OPTIONS" {
			return
		}

		var req struct {
			Token string `json:"token"`
		}
		json.NewDecoder(r.Body).Decode(&req)

		if req.Token == API_TOKEN_V2 {
			http.SetCookie(w, &http.Cookie{
				Name:     "argus_session",
				Value:    API_TOKEN_V2,
				Path:     "/",
				HttpOnly: true,
				Secure:   true,
				SameSite: http.SameSiteStrictMode,
			})
			json.NewEncoder(w).Encode(map[string]string{"status": "authenticated"})
		} else {
			http.Error(w, `{"error": "Invalid Token"}`, http.StatusUnauthorized)
		}
	})

	// SSE Telemetry Stream
	http.HandleFunc("/api/stats/stream", func(w http.ResponseWriter, r *http.Request) {
		enableCorsV2(&w)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
			return
		}

		authHeader := r.Header.Get("Authorization")
		cookie, _ := r.Cookie("argus_session")
		isAuthenticated := false
		if cookie != nil && cookie.Value == API_TOKEN_V2 {
			isAuthenticated = true
		} else if authHeader == "Bearer "+API_TOKEN_V2 {
			isAuthenticated = true
		}

		if !isAuthenticated && r.Method != "OPTIONS" {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		for {
			select {
			case <-r.Context().Done():
				return
			default:
				passed := make([]uint64, runtime.NumCPU())
				dropped := make([]uint64, runtime.NumCPU())
				var totalPassed, totalDropped uint64

				objs.TriageStats.Lookup(uint32(0), &passed)
				objs.TriageStats.Lookup(uint32(1), &dropped)

				for _, v := range passed {
					totalPassed += v
				}
				for _, v := range dropped {
					totalDropped += v
				}

				var mode uint32
				objs.TriageMode.Lookup(uint32(0), &mode)

				statsJson, _ := json.Marshal(StatsRespV2{
					Passed:  totalPassed,
					Dropped: totalDropped,
					Mode:    mode,
				})

				fmt.Fprintf(w, "data: %s\n\n", statsJson)
				flusher.Flush()

				time.Sleep(500 * time.Millisecond)
			}
		}
	})

	// Serve the UI dashboard
	http.Handle("/", http.FileServer(http.Dir("../../ui")))

	// Construct Secure TLS Server with Timeouts
	srv := &http.Server{
		Addr:              ":8443",
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		fmt.Println("[+] Argus v2 API & Dashboard listening on https://localhost:8443")
		log.Fatal(srv.ListenAndServeTLS("server.crt", "server.key"))
	}()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan
	fmt.Println("\n[-] Shutting down Argus v2.")
}

// --- Helper Functions ---

func initTokenBuckets(objs *bpf_v2Objects) {
	// Default bucket configurations per tier
	defaults := []bucketState{
		{Tokens: 100000000, RateBytesPerSec: 100000000, Capacity: 100000000}, // Tier 0: 100 MB/s (Control — effectively unlimited)
		{Tokens: 50000000, RateBytesPerSec: 50000000, Capacity: 50000000},    // Tier 1: 50 MB/s (Rescue Apps)
		{Tokens: 10000000, RateBytesPerSec: 10000000, Capacity: 10000000},    // Tier 2: 10 MB/s (Infrastructure)
		{Tokens: 1000000, RateBytesPerSec: 1000000, Capacity: 1000000},       // Tier 3: 1 MB/s (Civilian)
	}

	numCPU := runtime.NumCPU()
	for i, bucket := range defaults {
		tier := uint32(i)
		// PERCPU maps require a slice — one value per CPU core
		perCPUBucket := make([]bucketState, numCPU)
		for c := 0; c < numCPU; c++ {
			perCPUBucket[c] = bucket
		}
		if err := objs.TokenBucketMap.Update(tier, perCPUBucket, 0); err != nil {
			log.Printf("[!] Warning: Failed to init bucket for Tier %d: %v", i, err)
		} else {
			fmt.Printf("[+] Token Bucket Tier %d: %d B/s, Cap: %d B\n", i, bucket.RateBytesPerSec, bucket.Capacity)
		}
	}
}

func adaptiveLoadLoop(objs *bpf_v2Objects) {
	// This goroutine polls system metrics every 10ms and writes load_factor to the eBPF map.
	// In a production system, this would read NIC ring buffer stats via Netlink/ethtool.
	// For now, we approximate load from the drop/pass ratio.
	fmt.Println("[+] Adaptive Load Feedback Loop started (10ms interval)")

	var prevDropped, prevPassed uint64
	loadKey := uint32(0)

	for {
		time.Sleep(10 * time.Millisecond)

		dropped := make([]uint64, runtime.NumCPU())
		passed := make([]uint64, runtime.NumCPU())
		var totalDropped, totalPassed uint64

		objs.TriageStats.Lookup(uint32(1), &dropped)
		objs.TriageStats.Lookup(uint32(0), &passed)

		for _, v := range dropped {
			totalDropped += v
		}
		for _, v := range passed {
			totalPassed += v
		}

		// Calculate delta since last tick
		deltaDropped := totalDropped - prevDropped
		deltaPassed := totalPassed - prevPassed
		prevDropped = totalDropped
		prevPassed = totalPassed

		// Estimate load factor as percentage of drops in total traffic
		totalDelta := deltaDropped + deltaPassed
		var loadFactor uint32
		if totalDelta > 0 {
			loadFactor = uint32((deltaDropped * 100) / totalDelta)
		}

		objs.SystemLoadMap.Update(loadKey, loadFactor, 0)
	}
}

func enableCorsV2(w *http.ResponseWriter) {
	(*w).Header().Set("Access-Control-Allow-Origin", "*")
	(*w).Header().Set("Access-Control-Allow-Methods", "POST, GET, OPTIONS, PUT, DELETE")
	(*w).Header().Set("Access-Control-Allow-Headers", "Accept, Content-Type, Content-Length, Accept-Encoding, X-CSRF-Token, Authorization")
	(*w).Header().Set("Content-Type", "application/json")
}

func ip2intV2(ipStr string) uint32 {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return 0
	}
	return binary.BigEndian.Uint32(ip)
}
