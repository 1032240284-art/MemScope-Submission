
import json

from modules.network_analysis import analyze_network_connections

with open("results/netscan.json", encoding="utf-16") as file:
    network_data = json.load(file)

result = analyze_network_connections(network_data)

print("\n===== MEMSCOPE NETWORK ANALYSIS =====")
print("Total connections:", result["total_connections"])
print("Observations:", result["observations"])
