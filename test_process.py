
import json

from modules.process_analysis import (
    analyze_processes,
    compare_process_lists
)

# Read saved Volatility results
with open("results/pslist.json", encoding="utf-16") as file:
    pslist_data = json.load(file)

with open("results/psscan.json", encoding="utf-16") as file:
    psscan_data = json.load(file)

# Analyze processes
analysis = analyze_processes(pslist_data)

# Compare process lists
comparison = compare_process_lists(
    pslist_data,
    psscan_data
)

print("\n===== MEMSCOPE PROCESS ANALYSIS =====")
print("Total processes:", analysis["total_processes"])

print("\n===== PROCESS COMPARISON =====")
print("pslist count:", comparison["pslist_count"])
print("psscan count:", comparison["psscan_count"])
print("Processes only in psscan:", comparison["only_in_psscan"])
print(comparison["message"])
