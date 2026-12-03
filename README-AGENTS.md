# Wundervault MCP Server — Agent Configuration

How to configure `@wundervault/mcp-server` for different AI agent environments.

## Claude Code

Run `claude mcp add`, or add this to `~/.claude.json` (all projects) or a project's `.mcp.json`:

```json
{
  "mcpServers": {
    "wundervault": {
      "command": "wundervault-mcp",
      "env": {
        "WUNDERVAULT_AGENT_NAME": "<agent-name>"
      }
    }
  }
}
```

## Cursor

Add to `.cursor/mcp.json` in your project (or `~/.cursor/mcp.json` globally):

```json
{
  "mcpServers": {
    "wundervault": {
      "command": "wundervault-mcp",
      "env": {
        "WUNDERVAULT_AGENT_NAME": "<agent-name>"
      }
    }
  }
}
```

## OpenAI Agents SDK

```python
import asyncio
from agents import Agent, Runner
from agents.mcp import MCPServerStdio

async def main():
    async with MCPServerStdio(params={
        "command": "wundervault-mcp",
        "env": {"WUNDERVAULT_AGENT_NAME": "<agent-name>"},
    }) as wundervault:
        agent = Agent(name="my-agent", mcp_servers=[wundervault])
        result = await Runner.run(agent, "List my vault secrets.")
        print(result.final_output)

asyncio.run(main())
```

## Generic (npx, no global install)

```json
{
  "mcpServers": {
    "wundervault": {
      "command": "npx",
      "args": ["-y", "--package=@wundervault/mcp-server@2", "wundervault-mcp"],
      "env": {
        "WUNDERVAULT_AGENT_NAME": "<agent-name>"
      }
    }
  }
}
```

<a id="where-the-keys-actually-come-from"></a>

## Where the secrets actually come from

There is no credentials file and no secret in your MCP config. `wundervault-agent --enrol`
(with the claim code from the owner's vault) enrols the agent with the helper app, and the
helper app, running under its own account, holds the agent's secrets. The MCP server talks to it
over a local socket (`/run/wundervault/<name>.sock` on Linux,
`/var/lib/wundervault/run/<name>.sock` on macOS, a loopback port on Windows), authenticated
with the agent token in `~/.wundervault/agents/<name>.token`. The token stays in your own
home on purpose: it is the agent's identity, and moving it into the helper app's directory would
make it unreadable by the only party that needs it.

**The socket serves operations, not credentials.** The helper app does not hand the secrets over:
it lists entries, makes a web call, signs an SSH login, a payment or a signature. What
crosses the socket is the result, not the secret.

All your config has to say is which agent this is.

## Making a new key

- To create a key at a service, use `vault_new_key`, never `vault_call` (which refuses key-making addresses).
- You get the new key's id, not the key. It goes to the owner's vault and waits for them.
- Tell the owner it is waiting under Needs you. You cannot use it until they save it and give it to you.
- If you are told it is NOT KNOWN whether a key was made, look at the service's key list before trying again.

## Saving a secret you already have

- A key in a `.env` or config file, or printed by a command: use `vault_save_secret` with `from_file` or
  `from_command` (and `pick` for one `NAME=value` line or one JSON field). Never cat or echo it into the chat first.
- You get back the name, where it came from and its length. It waits for the owner under Needs you.

## Rotating a key

0. List the keys at the service and note the id of the OLD key (the one in use now).
1. `vault_new_key` with `replaces_entry_id` set to the secret being rotated.
2. Tell the owner, and wait until they press Replace in the vault. The secret keeps its entry id, name and rules.
3. Make a harmless call with that secret to prove the new value works.
4. Only then delete the OLD key at the service with `vault_call` (a DELETE with the old key's id). Never the id
   `vault_new_key` returned: that is the new key.
5. Tell the owner the old key is gone.

Never delete the old key before the new one has worked. Rolling a key in place (Cloudflare's
`PUT .../tokens/{id}/value`) is refused: it ends the old value at once. Where a service has no way to create keys
by API, the owner rotates by hand.

## Admin keys

- Use `vault_entries_list` to identify admin keys, which can change the server; it marks them.
- Use the everyday key by default to look at code, check health and read logs.
- Connect as the login the list shows for the key (`as wv-agent@host`). The everyday key and the admin key
  on one server usually log in as different users; the list names the admin key's everyday partner.
- Ask for admin access only when you need to make changes. A call with an admin key while admin
  access is off asks your owner and waits up to 5 minutes for them to open it, then runs; don't ask
  them to tell you "done".
- Call `vault_done` when finished.

## Tools your owner switches on and off

Your owner chooses which tools you have in **Settings → Agent tools**. A tool that is switched off isn't
listed to you and is refused if you call it. `vault_2fa_code` and `vault_request_secret` start off.
`vault_help` gives one tool's full instructions.

## What the server checks

Every request a helper app makes to Wundervault is signed with a private key that lives in the
helper app's own directory, which the agents cannot read; the owner confirmed its fingerprint
when pairing. The server refuses an unsigned request from an agent enrolled on a helper app, and
serves a secret's ciphertext only to the helper app that signed for it. A copy of the credential on
its own is not enough.

Version 2 is brokered only. The MCP server refuses to run without a helper app, and version 1's
hand-over mode, where the agent was given the secret, is gone from the server too.

On all three platforms the helper app has an account of its own. On Windows the boundary is an
NTFS access list rather than a file mode, an elevated administrator is inside it exactly as
root is on Linux, and `packaging\verify-windows.ps1` proves it from a throwaway unprivileged
account rather than reading the permissions back.

## Environment Variables Reference

| Variable | Description |
|---|---|
| `WUNDERVAULT_AGENT_NAME` | **Required.** Which registered agent this process is. |
| `WUNDERVAULT_AGENT_TOKEN` | Optional. Overrides the token file above. |
| `WUNDERVAULT_MOCK` | Optional. `1` returns labelled demo output and touches no real secret. |

## CLI Options

`--help` prints usage. `--url` is accepted and ignored: the vault's address comes from the
helper app, so a config cannot point the agent somewhere else. There are no `--api-key`,
`--enc-key`, or `--credentials` flags — unknown options are rejected.
