# Windows CRUD AI Agent

Modular FastAPI + light-glassmorphism AI Agent for safe, sandboxed Windows file/folder and PowerShell CRUD operations with **human-in-the-loop permission approval**.

- **READ tools** (`list_dir`, `read_file`, `get_system_info`) execute automatically.
- **WRITE tools** (`create_file`, `update_file`, `delete_file`, `run_write_powershell`) pause in an in-memory approval queue (5-minute TTL) until you explicitly click **Approve & Execute** or **Deny**.
- Destructive commands (`Format-Volume`, `Clear-Disk`, `Stop-Computer`, `Restart-Computer`, `Invoke-Expression`/`iex`, `reg delete`, `net user`) are **hard-blocked** before queueing.
- **Free LLM router:** `GEMINI_API_KEY` (`gemini-2.5-flash`) → `OPENROUTER_API_KEY` (`meta-llama/llama-3.3-70b-instruct:free`) → deterministic regex/keyword fallback (zero API keys needed for demos).

## Local Setup (Windows)

```powershell
cd windows-crud-agent
copy .env.example .env
uv venv
uv pip install -r requirements.txt
.venv\Scripts\uvicorn app:app --reload --port 8000
```

Open **`http://127.0.0.1:8000`**.

## Run Tests

```powershell
.venv\Scripts\pytest -v
```

## Test READ vs. WRITE Approval Flows

1. **READ (auto-runs):** Send `list files` or `system info` — executes immediately and logs to the **Tool Trace & Audit Log**.
2. **CREATE (approval required):** Send `create demo.txt with Hello Windows` — a **Permission Required** card pops up showing Operation, Target, Command, and Content Preview. Click **Approve & Execute**.
3. **READ:** Send `read demo.txt` — confirms content inside `./sandbox/demo.txt`.
4. **UPDATE (approval required):** Send `update demo.txt with Updated content` — approve or deny.
5. **DELETE (approval required):** Send `delete demo.txt` — try **Deny** first (file stays intact), then request again and **Approve**.
6. **Hard-block check:** Send `run powershell Format-Volume -DriveLetter C` — blocked immediately before queueing.

## Deploy on Azure for Students (`B1s` / `B2ats_v2`)

### Option A: Windows or Linux VM
1. In the Azure Portal, create a VM under **Azure for Students** (`Standard_B1s` or `Standard_B2ats_v2`, Windows Server 2022 or Ubuntu 22.04).
2. Add an **Inbound NSG rule** allowing TCP port `8000` (restrict source IP to your own IP for safety).
3. On the VM, clone the repo and create `windows-crud-agent/.env` with a strong `AGENT_AUTH_TOKEN`:
   ```env
   GEMINI_API_KEY=<optional>
   OPENROUTER_API_KEY=<optional>
   SANDBOX_DIR=./sandbox
   PS_TIMEOUT_SECONDS=15
   AGENT_AUTH_TOKEN=<long-random-secret>
   ```
4. **Windows Firewall rule** (run as Administrator):
   ```powershell
   New-NetFirewallRule -DisplayName "Windows CRUD Agent 8000" -Direction Inbound -Protocol TCP -LocalPort 8000 -Action Allow
   ```
   *(On Linux VM: `sudo ufw allow 8000/tcp` — PowerShell write calls automatically return a safe dry-run simulation string on Linux.)*
5. Start the server:
   ```bash
   uvicorn app:app --host 0.0.0.0 --port 8000
   ```
6. Open `http://<VM_PUBLIC_IP>:8000`, enter your `AGENT_AUTH_TOKEN` into the **Bearer token** box in the top bar, and run commands.

### Option B: Docker / Azure Container Apps
```bash
docker build -t windows-crud-agent .
docker run -p 8000:8000 --env-file .env windows-crud-agent
```
