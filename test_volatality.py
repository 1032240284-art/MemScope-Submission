
from utils.volatility_runner import run_volatility

# Enter the path of your memory image here
memory_file = "evidence/memory.raw"

try:
    print("Starting Volatility analysis...")

    result = run_volatility(
        memory_file,
        "windows.info"
    )

    print("\nAnalysis successful!")

    print("\nExtracted information:")
    print(result)

except FileNotFoundError as error:
    print("File Error:", error)

except Exception as error:
    print("Analysis Error:", error)
