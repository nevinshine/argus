//go:build !v2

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

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go bpf ../kern/hyperion_core.c -- -I../common

type WhitelistReq struct {
	IP string `json:"ip"`
}

var API_TOKEN string

func init() {
	API_TOKEN = os.Getenv("ARGUS_API_TOKEN")
	if API_TOKEN == "" {
		API_TOKEN = "argus-auth-token-123" // Fallback for local testing
	}
}

func authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		enableCors(&w)
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}

		authHeader := r.Header.Get("Authorization")
		cookie, _ := r.Cookie("argus_session")

		isAuthenticated := false
		if cookie != nil && cookie.Value == API_TOKEN {
			isAuthenticated = true
		} else if authHeader == "Bearer "+API_TOKEN {
			isAuthenticated = true
		}

		if !isAuthenticated {
			http.Error(w, `{"error": "Unauthorized Access"}`, http.StatusUnauthorized)
			return
		}

		next.ServeHTTP(w, r)
	}
}

type StatsResp struct {
	Passed  uint64 `json:"passed"`
	Dropped uint64 `json:"dropped"`
	Mode    uint32 `json:"mode"`
}

func main() {
	ifaceName := flag.String("iface", "wlp1s0", "Interface to attach XDP")
	flag.Parse()

	fmt.Println("[+] Booting Argus MVP Controller...")

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal(err)
	}

	objs := bpfObjects{}
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatalf("[-] Load BPF failed: %v", err)
	}
	defer objs.Close()

	iface, err := net.InterfaceByName(*ifaceName)
	if err != nil {
		log.Fatalf("[-] Interface %s not found", *ifaceName)
	}

	l, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.HyperionFilter,
		Interface: iface.Index,
	})
	if err != nil {
		log.Fatalf("[-] XDP Attach failed: %v", err)
	}
	defer l.Close()

	fmt.Printf("[+] Argus XDP attached to %s\n", *ifaceName)

	// --- REST API SETUP ---

	// Enable Emergency Mode
	http.HandleFunc("/api/triage/enable", authMiddleware(func(w http.ResponseWriter, r *http.Request) {
		objs.TriageMode.Update(uint32(0), uint32(1), 0)
		json.NewEncoder(w).Encode(map[string]string{"status": "Emergency Mode ACTIVATED"})
		fmt.Println("[!] EMERGENCY MODE ACTIVATED - Dropping non-essential traffic!")
	}))

	// Disable Emergency Mode
	http.HandleFunc("/api/triage/disable", authMiddleware(func(w http.ResponseWriter, r *http.Request) {
		objs.TriageMode.Update(uint32(0), uint32(0), 0)
		json.NewEncoder(w).Encode(map[string]string{"status": "Normal Mode Restored"})
		fmt.Println("[+] Normal Mode Restored.")
	}))

	// Secure Login Endpoint for HttpOnly Cookies
	http.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		enableCors(&w)
		if r.Method == "OPTIONS" {
			return
		}

		var req struct {
			Token string `json:"token"`
		}
		json.NewDecoder(r.Body).Decode(&req)

		if req.Token == API_TOKEN {
			http.SetCookie(w, &http.Cookie{
				Name:     "argus_session",
				Value:    API_TOKEN,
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

	// Whitelist an IP
	http.HandleFunc("/api/whitelist", authMiddleware(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "OPTIONS" {
			return
		}
		var req WhitelistReq
		json.NewDecoder(r.Body).Decode(&req)

		ipInt := ip2int(req.IP)
		if ipInt != 0 {
			objs.VipWhitelist.Update(ipInt, uint8(1), 0)
			fmt.Printf("[+] Whitelisted Rescue IP: %s\n", req.IP)
		}
		json.NewEncoder(w).Encode(map[string]string{"status": "whitelisted", "ip": req.IP})
	}))

	// Get Telemetry Stats via Server-Sent Events (SSE)
	http.HandleFunc("/api/stats/stream", func(w http.ResponseWriter, r *http.Request) {
		enableCors(&w)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
			return
		}

		// Auth check (using Cookie or fallback to Bearer for backward compat in MVP)
		authHeader := r.Header.Get("Authorization")
		cookie, _ := r.Cookie("argus_session")

		isAuthenticated := false
		if cookie != nil && cookie.Value == API_TOKEN {
			isAuthenticated = true
		} else if authHeader == "Bearer "+API_TOKEN {
			isAuthenticated = true
		}

		if !isAuthenticated && r.Method != "OPTIONS" {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		for {
			select {
			case <-r.Context().Done():
				return // Client disconnected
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

				statsJson, _ := json.Marshal(StatsResp{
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
		fmt.Println("[+] Argus API & Dashboard listening on https://localhost:8443")
		log.Fatal(srv.ListenAndServeTLS("server.crt", "server.key"))
	}()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan
	fmt.Println("\n[-] Shutting down Argus.")
}

func enableCors(w *http.ResponseWriter) {
	(*w).Header().Set("Access-Control-Allow-Origin", "*")
	(*w).Header().Set("Access-Control-Allow-Methods", "POST, GET, OPTIONS, PUT, DELETE")
	(*w).Header().Set("Access-Control-Allow-Headers", "Accept, Content-Type, Content-Length, Accept-Encoding, X-CSRF-Token, Authorization")
	(*w).Header().Set("Content-Type", "application/json")
}

func ip2int(ipStr string) uint32 {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return 0
	}
	return binary.BigEndian.Uint32(ip)
}
