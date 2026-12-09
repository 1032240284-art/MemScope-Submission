
from modules.threat_scoring import calculate_threat_score

process_comparison = {
    "only_in_psscan": [400, 500]
}

network_analysis = {
    "observations": [
        "PID 400 has no remote address recorded."
    ]
}

result = calculate_threat_score(
    process_comparison,
    network_analysis
)

print("MEMSCOPE THREAT ASSESSMENT")
print("--------------------------")
print("Risk Score:", result["risk_score"], "/ 100")
print("Risk Level:", result["risk_level"])

print("\nFindings:")
for finding in result["findings"]:
    print("-", finding)
