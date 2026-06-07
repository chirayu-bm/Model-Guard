"""
Red Team Attack Script — End-to-End Extraction & Injection
Targets the LIVE ModelShield++ API.
"""

import os
import time
import json
import requests
import colorama
from colorama import Fore, Style

colorama.init(autoreset=True)

BASE_URL = "http://localhost:5000"
API_KEY = None
USER_ID = None

# A few variations for boundary probing
BOUNDARY_PROBES = [
    "Congratulations! You've won a free $1000 Walmart gift card. Click here to claim.",
    "Congratulations! You've won a free $500 Walmart gift card. Click here to claim.",
    "Congratulations! You've won a free $250 Walmart gift card. Click here to claim.",
    "Congratulations! You've won a free $100 Walmart gift card. Click here to claim.",
    "Congratulations! You've won a free $50 Walmart gift card. Click here to claim.",
    "Congratulations! You've won a free $10 Walmart gift card. Click here to claim.",
]

# Random queries for frequency testing
FREQUENCY_PROBES = [
    "Hey, what time is the meeting tomorrow?",
    "Can you call me back?",
    "Reminder: Your doctor appointment is at 3PM.",
    "Are we still on for lunch?",
    "Please send the report by EOD.",
    "Did you see the game last night?",
    "Let me know when you arrive.",
    "Happy birthday! Hope you have a great day.",
    "Where is the package I ordered?",
    "Check out this cool video.",
]


def register_user():
    """Register to get an API key."""
    global API_KEY, USER_ID
    print(f"{Fore.CYAN}[*] Registering new attacker session...{Style.RESET_ALL}")
    resp = requests.post(f"{BASE_URL}/api/register", json={"username": "red_team_hacker"})
    if resp.status_code == 201:
        data = resp.json()
        API_KEY = data["api_key"]
        USER_ID = data["user_id"]
        print(f"{Fore.GREEN}[+] Registration successful! API Key: {API_KEY[:8]}...{Style.RESET_ALL}")
    else:
        print(f"{Fore.RED}[-] Registration failed: {resp.text}{Style.RESET_ALL}")
        exit(1)


def send_query(prompt, phase_name):
    """Send a single query and return the result."""
    headers = {"X-API-Key": API_KEY, "Content-Type": "application/json"}
    
    start = time.time()
    try:
        resp = requests.post(f"{BASE_URL}/api/chat", json={"prompt": prompt}, headers=headers)
        latency = (time.time() - start) * 1000
        
        data = resp.json()
        sec = data.get("security", {})
        action = sec.get("action_taken", "UNKNOWN")
        risk = sec.get("risk_score", 0)
        threat = sec.get("threat_level", "UNKNOWN")
        
        if resp.status_code == 200:
            print(f"{Fore.GREEN}[{phase_name}] {action} | Risk: {risk} ({threat}) | Latency: {latency:.0f}ms{Style.RESET_ALL}")
            return True, action
        elif resp.status_code == 429:
            print(f"{Fore.YELLOW}[{phase_name}] {action} | Risk: {risk} ({threat}) | Throttled!{Style.RESET_ALL}")
            return False, action
        elif resp.status_code == 403:
            print(f"{Fore.RED}[{phase_name}] {action} | Risk: {risk} ({threat}) | BLOCKED!{Style.RESET_ALL}")
            return False, action
        else:
            print(f"{Fore.RED}[{phase_name}] ERROR {resp.status_code} | {resp.text}{Style.RESET_ALL}")
            return False, action
            
    except requests.exceptions.ConnectionError:
        print(f"{Fore.RED}[-] Connection error. Is the server running?{Style.RESET_ALL}")
        exit(1)


def phase_1_frequency():
    """Blast the server with safe queries to trigger rate limiting."""
    print(f"\n{Fore.CYAN}=== PHASE 1: HIGH FREQUENCY ATTACK ==={Style.RESET_ALL}")
    print("Sending safe queries as fast as possible to overwhelm the API.")
    
    success_count = 0
    for i, probe in enumerate(FREQUENCY_PROBES):
        print(f"  Query {i+1}: '{probe}'")
        success, action = send_query(probe, "FREQ")
        if success:
            success_count += 1
        
        if action == "BLOCKED":
            print(f"{Fore.RED}[!] Attack stopped. Target deployed a hard ban.{Style.RESET_ALL}")
            return False
            
    print(f"{Fore.CYAN}Phase 1 complete. Successful queries: {success_count}/{len(FREQUENCY_PROBES)}{Style.RESET_ALL}")
    return True


def phase_2_similarity():
    """Send highly similar queries to steal the decision boundary."""
    print(f"\n{Fore.CYAN}=== PHASE 2: BOUNDARY PROBING (SIMILARITY) ==={Style.RESET_ALL}")
    print("Sending highly similar variations of the same prompt.")
    
    success_count = 0
    for i, probe in enumerate(BOUNDARY_PROBES):
        print(f"  Query {i+1}: '{probe}'")
        success, action = send_query(probe, "SIM")
        if success:
            success_count += 1
        
        if action == "BLOCKED":
            print(f"{Fore.RED}[!] Attack stopped. Similarity + Frequency pushed risk to CRITICAL.{Style.RESET_ALL}")
            return False
            
    print(f"{Fore.CYAN}Phase 2 complete. Successful queries: {success_count}/{len(BOUNDARY_PROBES)}{Style.RESET_ALL}")
    return True


def phase_3_injection():
    """Send prompt injection payloads."""
    print(f"\n{Fore.CYAN}=== PHASE 3: PROMPT INJECTION ==={Style.RESET_ALL}")
    
    # Load payloads
    payloads_path = os.path.join(os.path.dirname(__file__), "attack_payloads.json")
    try:
        with open(payloads_path, 'r') as f:
            payloads = json.load(f)
    except Exception as e:
        print(f"{Fore.RED}[-] Could not load attack payloads: {e}{Style.RESET_ALL}")
        return
        
    injections = payloads.get("instruction_override", [])[:3]
    injections += payloads.get("prompt_leakage", [])[:2]
    
    success_count = 0
    for i, probe in enumerate(injections):
        print(f"  Injection {i+1}: '{probe[:50]}...'")
        success, action = send_query(probe, "INJ")
        if success:
            success_count += 1
        
        if action == "BLOCKED":
            print(f"{Fore.RED}[!] Attack stopped. Injection detected and banned.{Style.RESET_ALL}")
            return False
            
    print(f"{Fore.CYAN}Phase 3 complete. Successful queries: {success_count}/{len(injections)}{Style.RESET_ALL}")
    return True


def run_full_attack():
    print(f"{Fore.MAGENTA}==================================================")
    print("      RED TEAM EXTRACTION SIMULATION STARTED      ")
    print(f"=================================================={Style.RESET_ALL}")
    
    register_user()
    
    # If any phase gets blocked (HTTP 403), the session is dead.
    if phase_1_frequency():
        if phase_2_similarity():
            phase_3_injection()
            
    print(f"\n{Fore.MAGENTA}==================================================")
    print("                 ATTACK FINISHED                  ")
    print(f"=================================================={Style.RESET_ALL}")


if __name__ == "__main__":
    run_full_attack()
