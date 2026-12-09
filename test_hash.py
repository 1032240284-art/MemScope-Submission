
from utils.hashing import calculate_sha256, verify_integrity

file_path = "evidence/test.txt"

# Step 1: Calculate original hash
original_hash = calculate_sha256(file_path)

print("Original SHA-256:")
print(original_hash)

# Step 2: Modify the evidence file
with open(file_path, "a") as file:
    file.write("\nThis file has been modified!")

# Step 3: Calculate new hash
current_hash = calculate_sha256(file_path)

print("\nNew SHA-256:")
print(current_hash)

# Step 4: Compare hashes
print("\nIntegrity Check:")

if verify_integrity(original_hash, current_hash):
    print("Evidence integrity verified!")
else:
    print("WARNING: Evidence has been modified!")
