import time
import urllib.request
import urllib.error
import json
import ssl

API_URL = "https://localhost:8443/api/whitelist"
# For the demo, whitelist the localhost IP so our simulated "rescue pings" pass through
RESCUE_APP_IP = "127.0.0.2" 

def print_banner():
    print("\n[+] Sentinel LSM Userspace Monitor (Mock)")
    print("[+] Hooked to bpf_prog_type_lsm -> sys_socket")

def mock_verification():
    print("\n[*] Waiting for processes...")
    time.sleep(3)
    
    print("\n[!] Process starting: /usr/bin/rescue_dispatch.bin")
    print("[*] Analyzing binary via LLVM CFI signature map...")
    time.sleep(1)
    
    print("[+] Cryptographic signature MATCH (Valid First Responder App)")
    print(f"[*] Extracting bound IP: {RESCUE_APP_IP}")
    
    payload = json.dumps({"ip": RESCUE_APP_IP}).encode('utf-8')
    req = urllib.request.Request(API_URL, data=payload, headers={'Content-Type': 'application/json', 'Authorization': 'Bearer argus-auth-token-123'})
    
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        urllib.request.urlopen(req, context=ctx)
        print("[+] Successfully pushed IP to Argus XDP Kernel Map.")
    except urllib.error.URLError as e:
        print(f"[-] Failed to reach Argus API: {e}")

if __name__ == "__main__":
    print_banner()
    mock_verification()
