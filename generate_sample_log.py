"""Generates a SYNTHETIC auth.log for testing the analyzer (no real data)."""
import random

random.seed(7)
attackers = {"203.0.113.45": ["root", "admin", "oracle", "test"],
             "198.51.100.23": ["root", "ubuntu"],
             "192.0.2.77": ["pi", "admin"]}
lines = []
for ip, users in attackers.items():
    for i in range(random.randint(12, 30)):
        u = random.choice(users)
        inv = "invalid user " if u not in ("root", "ubuntu") else ""
        lines.append(f"Nov 28 02:{random.randint(0,59):02d}:{random.randint(0,59):02d} "
                     f"server sshd[{random.randint(1000,9999)}]: Failed password for "
                     f"{inv}{u} from {ip} port {random.randint(30000,60000)} ssh2")
# a legit user who mistyped twice, then logged in
for _ in range(2):
    lines.append("Nov 28 09:10:11 server sshd[2222]: Failed password for abir from 192.168.1.20 port 51000 ssh2")
lines.append("Nov 28 09:10:30 server sshd[2222]: Accepted password for abir from 192.168.1.20 port 51001 ssh2")
lines.sort(key=lambda l: l[:15])
open("sample_auth.log", "w").write("\n".join(lines) + "\n")
print("sample_auth.log created")