import os
from dotenv import load_dotenv
load_dotenv()

from l3.reasoning.ai_client import AIClient, LLMUnavailableError

print("Creating AIClient...")
client = AIClient()
print("Model: " + client.model)
print("Base URL: " + client._base_url)

print("Sending minimal completion request (15s timeout)...")
import time
t0 = time.time()
try:
    result = client.complete(
        system_prompt="You are a helpful assistant.",
        user_prompt="Say hello in exactly 5 words.",
        max_tokens=50,
    )
    t1 = time.time()
    print("SUCCESS in " + str(round(t1 - t0, 1)) + "s: " + str(result))
except LLMUnavailableError as e:
    print("LLMUnavailableError: " + str(e))
except Exception as e:
    print("ERROR after " + str(round(time.time() - t0, 1)) + "s: " + type(e).__name__ + ": " + str(e))
