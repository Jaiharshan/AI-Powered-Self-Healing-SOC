import time
from soc.feedback import self_heal_tick

# Scheduler to run self-heal tick every specified interval

def run_self_heal_scheduler(interval_seconds=300): # Default is set to 5 minutes
    print(f"[+] Starting Self-Heal scheduler (every {interval_seconds} seconds)...")

    while True:
        print("[*] Running self-heal tick...")
        actions = self_heal_tick()

        if actions:
            print("[+] Self-heal actions performed:")
            for a in actions:
                print("   -", a)
        else:
            print("[*] No changes this cycle.")

        time.sleep(interval_seconds)


if __name__ == "__main__":
    run_self_heal_scheduler()
