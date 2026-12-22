"""Optional, bounded smoke checks against RIPE NCC's public data services."""

import asyncio
import json

import httpx
import websockets


async def ris():
    uri = "wss://ris-live.ripe.net/v1/ws/"
    async with websockets.connect(uri, open_timeout=12, max_size=2**20) as conn:
        await conn.send(
            json.dumps(
                {
                    "type": "ris_subscribe",
                    "data": {
                        "type": "UPDATE",
                        "prefix": "104.16.0.0/13",
                        "moreSpecific": True,
                        "socketOptions": {"acknowledge": True},
                    },
                }
            )
        )
        for _ in range(4):
            raw = await asyncio.wait_for(conn.recv(), 25)
            message = json.loads(raw)
            print("RIS", message.get("type"), str(message.get("data"))[:350])


def validator():
    with httpx.Client(timeout=20, follow_redirects=False) as client:
        status = client.get("https://rpki-validator.ripe.net/api/v1/status")
        print("Routinator status", status.status_code, status.text[:400])
        with client.stream("GET", "https://rpki-validator.ripe.net/json") as response:
            print("Routinator JSON", response.status_code, response.headers.get("content-length"))
            print(next(response.iter_bytes())[:500])


async def main():
    result = await asyncio.gather(ris(), asyncio.to_thread(validator), return_exceptions=True)
    for error in result:
        if isinstance(error, Exception):
            print(type(error).__name__, str(error)[:200])


if __name__ == "__main__":
    asyncio.run(main())
