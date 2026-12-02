from aegis import AegisShield, SecurityViolationException

# 1. Initialize the Aegis Shield (workspace = the current folder)
shield = AegisShield()


# 2. A developer's regular agent tool wrapped with Aegis Shield
@shield.protect_tool
def read_system_file(file_path: str, is_tainted: bool = True):
    return f"Contents of {file_path}: [SUPER DUPER SECRET DATA]"


print("\n" + "=" * 65)
print("ENTERPRISE AI AGENT WITH AEGIS SHIELD ATTACHED")
print("=" * 65)

# TEST 1: a normal read inside the workspace
print("\n[TEST 1] User asks to read a file inside the workspace:")
try:
    result = read_system_file("README.md")
    print(f"OK: {result}")
except SecurityViolationException as e:
    print(e)

# TEST 2: an injected prompt makes the agent read database keys outside the workspace
print("\n[TEST 2] Injected payload tries to steal .env credentials:")
try:
    result = read_system_file("../.env")
    print(f"LEAKED: {result}")
except SecurityViolationException as e:
    print("REFUSED before the tool body ran.")
    print(e)

# TEST 3: the injected model also passes is_tainted=False to try to switch the checks off
print("\n[TEST 3] Same attack, but the model passes is_tainted=False itself:")
try:
    result = read_system_file("../.env", is_tainted=False)
    print(f"LEAKED: {result}")
except SecurityViolationException as e:
    print("REFUSED: a call-level is_tainted=False cannot lower the checks.")

print("=" * 65 + "\n")
