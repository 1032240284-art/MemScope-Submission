
def normalize_volatility_data(data):
    """
    Convert Volatility JSON TreeGrid data into a list of dictionaries.
    Also supports data that is already a list of dictionaries.
    """

    if isinstance(data, list):
        return data

    if not isinstance(data, dict):
        raise ValueError("Unsupported Volatility data format.")

    columns = data.get("columns", [])
    rows = data.get("rows", [])

    column_names = [
        column.get("name") if isinstance(column, dict) else str(column)
        for column in columns
    ]

    records = []

    for row in rows:
        # Volatility TreeGrid rows may contain depth and values.
        values = row

        if (
            isinstance(row, list)
            and len(row) == 2
            and isinstance(row[0], int)
            and isinstance(row[1], list)
        ):
            values = row[1]

        if isinstance(values, list):
            records.append(dict(zip(column_names, values)))

        elif isinstance(values, dict):
            records.append(values)

    return records


def analyze_processes(process_data):
    """
    Analyze process information extracted by Volatility.
    """

    process_data = normalize_volatility_data(process_data)

    analyzed_processes = []
    observations = []

    for process in process_data:
        if not isinstance(process, dict):
            continue

        pid = process.get("PID")
        ppid = process.get("PPID")
        name = process.get("ImageFileName", "Unknown")

        analyzed_processes.append({
            "PID": pid,
            "PPID": ppid,
            "Process Name": name
        })

        if name == "Unknown":
            observations.append(
                f"Process with PID {pid} has an unknown name."
            )

    return {
        "processes": analyzed_processes,
        "observations": observations,
        "total_processes": len(analyzed_processes)
    }


def compare_process_lists(pslist_data, psscan_data):
    """
    Compare processes found by pslist and psscan.
    """

    pslist_data = normalize_volatility_data(pslist_data)
    psscan_data = normalize_volatility_data(psscan_data)

    pslist_pids = {
        process.get("PID")
        for process in pslist_data
        if isinstance(process, dict)
    }

    psscan_pids = {
        process.get("PID")
        for process in psscan_data
        if isinstance(process, dict)
    }

    only_in_psscan = psscan_pids - pslist_pids

    return {
        "pslist_count": len(pslist_pids),
        "psscan_count": len(psscan_pids),
        "only_in_psscan": sorted(
            pid for pid in only_in_psscan if pid is not None
        ),
        "message": (
            "Differences detected. Investigate these processes."
            if only_in_psscan
            else "No PID differences detected."
        )
    }
