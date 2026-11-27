# py-home-connect

Lightweight sync/async Python client for the Home Connect Cloud API (OAuth2 PKCE + REST + SSE).

## Installation

```bash
pip install -e ".[dev]"
```

## CLI Usage

```bash
# Authenticate once using OAuth2 PKCE (saves session to ~/.config/py-home-connect/session.json)
home-connect-cli login

# Or use tokens via environment variables
export HC_REFRESH_TOKEN="your-refresh-token"
# export HC_ACCESS_TOKEN="your-access-token"

home-connect-cli devices
home-connect-cli status
home-connect-cli settings
home-connect-cli programs
home-connect-cli events
home-connect-cli monitor --output hob_sessions.jsonl
```

## Library Usage

```python
from py_home_connect import AsyncHomeConnectClient, HobSessionTracker

async with AsyncHomeConnectClient(region="EU") as client:
    client.restore_session({"refresh_token": "..."})
    appliances = await client.get_appliances()
    status = await client.get_status(appliances[0].ha_id)
```
