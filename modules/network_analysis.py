
def analyze_network_connections(network_data):
    """
    Analyze network connection records extracted by Volatility.
    """

    if not isinstance(network_data, list):
        raise ValueError("Network data must be a list.")

    connections = []
    observations = []

    for item in network_data:
        if not isinstance(item, dict):
            continue

        connection = {
            "PID": item.get("PID"),
            "Process": item.get("Owner", "Unknown"),
            "Protocol": item.get("Proto", "Unknown"),
            "Local Address": item.get("LocalAddr", "Unknown"),
            "Local Port": item.get("LocalPort", "Unknown"),
            "Remote Address": item.get("ForeignAddr", "Unknown"),
            "Remote Port": item.get("ForeignPort", "Unknown"),
            "State": item.get("State", "Unknown")
        }

        connections.append(connection)

    if not connections:
        observations.append(
            "No network connection records were detected."
        )

    return {
        "connections": connections,
        "total_connections": len(connections),
        "observations": observations
    }
