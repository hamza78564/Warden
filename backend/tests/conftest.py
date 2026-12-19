import os

# Tests never call the internet: the Pwned Passwords check is off unless a test switches it on with a fake.
os.environ.setdefault("WARDEN_PWNED_CHECK", "0")
