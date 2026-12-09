
from modules.report_generator import generate_report
from pathlib import Path

sample_threat_result = {
    "risk_score": 35,
    "risk_level": "Medium",
    "findings": [
        "2 processes found only by psscan.",
        "1 network record needs review."
    ]
}

Path("results").mkdir(exist_ok=True)

report_path = generate_report(sample_threat_result)

print("PDF report generated successfully!")
print("Location:", report_path)
