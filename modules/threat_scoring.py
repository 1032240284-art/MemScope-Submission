
def calculate_threat_score(process_comparison, network_analysis):
    """
    Calculate an illustrative risk score from forensic indicators.
    Maximum score: 100.
    """

    score = 0
    findings = []

    # Indicator 1: Processes found only by psscan
    unusual_pids = process_comparison.get("only_in_psscan", [])

    if unusual_pids:
        score += min(len(unusual_pids) * 15, 30)
        findings.append(
            f"{len(unusual_pids)} process(es) found only by psscan."
        )

    # Indicator 2: Network records with no remote address
    observations = network_analysis.get("observations", [])

    if observations:
        score += min(len(observations) * 5, 20)
        findings.append(
            f"{len(observations)} network record(s) need review."
        )

    # Keep score within 0–100
    score = min(score, 100)

    if score >= 60:
        risk_level = "High"
    elif score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    if not findings:
        findings.append("No configured risk indicators detected.")

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "findings": findings
    }
