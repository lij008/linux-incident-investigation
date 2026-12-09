import argparse
import asyncio
import time
import aiohttp

parser = argparse.ArgumentParser(
    description="HTTP Request Test"
)

parser.add_argument(
    "target",
    help="Target IP address or URL"
)

args = parser.parse_args()

TARGET_URL = args.target

if not TARGET_URL.startswith(("http://", "https://")):
    TARGET_URL = "http://" + TARGET_URL

CONCURRENCY = 10
DELAY_BETWEEN_REQUESTS = 0.1
DURATION = 30


async def worker(session: aiohttp.ClientSession, worker_id: int, deadline: float):

    while time.monotonic() < deadline:

        start_time = time.monotonic()

        try:
            async with session.get(TARGET_URL) as response:

                await response.read()

                elapsed = (time.monotonic() - start_time) * 1000

                print(
                    f"[Worker {worker_id}] "
                    f"Status: {response.status} | "
                    f"Time: {elapsed:.1f}ms"
                )

        except Exception as e:
            print(f"[Worker {worker_id}] Error: {e}")

        await asyncio.sleep(DELAY_BETWEEN_REQUESTS)


async def main():

    print(f"Target: {TARGET_URL}")
    print(f"Concurrency: {CONCURRENCY}")
    print(f"Request delay: {DELAY_BETWEEN_REQUESTS}s")
    print(f"Test duration: {DURATION}s")
    print("Press Ctrl+C to stop.\n")

    timeout = aiohttp.ClientTimeout(total=10)

    connector = aiohttp.TCPConnector(limit=CONCURRENCY)

    deadline = time.monotonic() + DURATION

    async with aiohttp.ClientSession(
        connector=connector,
        timeout=timeout
    ) as session:

        tasks = [
            asyncio.create_task(worker(session, i, deadline))
            for i in range(CONCURRENCY)
        ]

        await asyncio.gather(*tasks)

    print("\nTest completed.")


if __name__ == "__main__":

    try:
        asyncio.run(main())

    except KeyboardInterrupt:
        print("\nStopped by user.")
