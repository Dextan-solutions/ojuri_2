# Ojuri Installation Guide

This guide walks you through installing Ojuri and everything it needs to run, on either the SIFT Workstation (easy path) or a manually-configured Ubuntu system. Every step has a verification command so you know it worked.

If you're new to Ojuri, also read [`01-concepts.md`](01-concepts.md) first — it explains what Ojuri is and why it works.

---

## Table of contents

1. [Choose your path](#1-choose-your-path)
2. [Path A: SIFT Workstation (easy)](#2-path-a-sift-workstation-easy)
3. [Path B: Ubuntu manual install](#3-path-b-ubuntu-manual-install)
4. [Install Claude Code](#4-install-claude-code)
5. [Install Ojuri](#5-install-ojuri)
6. [Verify the full installation](#6-verify-the-full-installation)
7. [Environment variables Ojuri respects](#7-environment-variables-ojuri-respects)
8. [Common installation problems](#8-common-installation-problems)
9. [What's next](#9-whats-next)

---

## 1. Choose your path

Ojuri needs several DFIR tools plus Python, Node.js, and Claude Code. You have two installation paths:

### Path A: SIFT Workstation (recommended)

The SANS SIFT Workstation is a free Ubuntu-based VM with most DFIR tools pre-installed. If you're using SIFT, jump to [Section 2](#2-path-a-sift-workstation-easy). You only need to install Claude Code and Ojuri itself.

Download SIFT: https://www.sans.org/tools/sift-workstation/

### Path B: Ubuntu/Debian manual install

If you're using vanilla Ubuntu 24.04 (or similar Debian-based system), you need to install the DFIR tools yourself. Jump to [Section 3](#3-path-b-ubuntu-manual-install).

### Either path

After completing path A or B, **everyone** does sections 4-6 (Claude Code, Ojuri install, verification).

### What you do NOT need

- A Windows machine — Ojuri analyzes Windows evidence on Linux
- Administrator privileges on the target Windows machine — you only need a disk image
- Internet access during analysis — Ojuri works on offline evidence, but Claude Code itself needs internet for API calls

---

## 2. Path A: SIFT Workstation (easy)

The SIFT Workstation comes with most tools pre-installed. Verify each one is present:

### Python 3.12+

```bash
python3 --version
# Expected: Python 3.12.x or newer
```

If older than 3.12, SIFT may have multiple versions:

```bash
ls /usr/bin/python3* 2>/dev/null
# Look for python3.12; if present, use it directly
python3.12 --version
```

### RegRipper

Used for Windows registry parsing.

```bash
rip.pl -h 2>&1 | head -3
# Expected: a help banner mentioning "Registry Ripper"
which rip.pl
# Expected: /usr/local/bin/rip.pl or /usr/share/regripper/rip.pl
```

### MFTECmd

Used to parse the NTFS Master File Table.

```bash
MFTECmd 2>&1 | head -3
# Expected: a help banner from Eric Zimmerman's MFTECmd tool
```

On SIFT, `MFTECmd` is a small wrapper script at `/usr/local/bin/MFTECmd` that runs the actual .NET binary at `/opt/zimmermantools/MFTECmd.dll` via the .NET runtime. If you see "command not found", run:

```bash
ls /opt/zimmermantools/ | grep MFTECmd
# Expected: MFTECmd.dll, MFTECmd.exe, MFTECmd.runtimeconfig.json
dotnet --version
# Expected: 8.0.x or 9.0.x
```

If those files exist but `MFTECmd` command isn't on PATH, set the environment variable Ojuri reads (see [Section 7](#7-environment-variables-ojuri-respects)) or create the wrapper:

```bash
cat <<'EOF' | sudo tee /usr/local/bin/MFTECmd > /dev/null
#!/bin/bash
dotnet /opt/zimmermantools/MFTECmd.dll ${*}
EOF
sudo chmod +x /usr/local/bin/MFTECmd
```

### libewf (for mounting E01 images)

```bash
ewfmount -h 2>&1 | head -3
# Expected: usage banner from ewfmount
```

If missing:

```bash
sudo apt install -y libewf-utils
```

### Volatility 3 (optional but recommended)

Needed only if you want memory analysis (the `get_memory_pslist` primitive).

```bash
vol -h 2>&1 | head -3
# Expected: usage banner from Volatility 3
```

If missing, see [Section 3](#3-path-b-ubuntu-manual-install) — Volatility install instructions.

### pyscca (Prefetch parsing library)

```bash
python3 -c "import pyscca; print(pyscca.__version__)" 2>&1
# Expected: a version number like 20240526 or similar
```

If missing:

```bash
sudo apt install -y python3-pyscca
```

### Skip ahead

If everything above passed, skip to [Section 4: Install Claude Code](#4-install-claude-code).

---

## 3. Path B: Ubuntu manual install

If you're on Ubuntu 24.04 (or similar Debian-based system) without SIFT, install everything manually.

### 3.1. System packages

```bash
sudo apt update
sudo apt install -y \
  python3.12 python3.12-venv python3.12-dev python3-pip \
  python3-pyscca \
  git curl wget jq unzip \
  libewf-utils ntfs-3g fuse3 \
  regripper
```

What each one does:

- `python3.12*` — Python interpreter, venv module, dev headers
- `python3-pyscca` — Python bindings for libscca (used by `get_prefetch_entries`)
- `git curl wget jq unzip` — general utilities, needed by various scripts
- `libewf-utils` — provides `ewfmount` for E01 (EnCase) disk images
- `ntfs-3g fuse3` — NTFS filesystem support
- `regripper` — RegRipper3 for Windows registry parsing

### 3.2. .NET runtime (for MFTECmd)

Eric Zimmerman's MFTECmd is a .NET application. Install the .NET 9 runtime:

```bash
# Add the Microsoft package signing key
wget https://packages.microsoft.com/config/ubuntu/24.04/packages-microsoft-prod.deb
sudo dpkg -i packages-microsoft-prod.deb
rm packages-microsoft-prod.deb

# Install the .NET 9 runtime
sudo apt update
sudo apt install -y dotnet-runtime-9.0
```

Verify:

```bash
dotnet --version
# Expected: 9.0.x
```

(.NET 8 also works for Zimmerman tools if 9 isn't available for your Ubuntu version.)

### 3.3. MFTECmd

Download Eric Zimmerman's MFTECmd and place it where Ojuri expects:

```bash
# Create the tools directory
sudo mkdir -p /opt/zimmermantools
cd /tmp

# Download MFTECmd (~3 MB)
wget https://download.ericzimmermanstools.com/net9/MFTECmd.zip

# Extract into /opt/zimmermantools/
sudo unzip -o MFTECmd.zip -d /opt/zimmermantools/
rm MFTECmd.zip

# Create a wrapper command on PATH
cat <<'EOF' | sudo tee /usr/local/bin/MFTECmd > /dev/null
#!/bin/bash
dotnet /opt/zimmermantools/MFTECmd.dll ${*}
EOF
sudo chmod +x /usr/local/bin/MFTECmd
```

Verify:

```bash
MFTECmd 2>&1 | head -3
# Expected: help banner from MFTECmd
```

### 3.4. Volatility 3 (for memory analysis)

If you want to do memory analysis (the `get_memory_pslist` primitive), install Volatility 3. Two ways:

**Option A — via pip (simpler):**

```bash
# In a Python venv so it doesn't pollute system Python
python3.12 -m venv ~/.venvs/volatility
source ~/.venvs/volatility/bin/activate
pip install --upgrade pip
pip install volatility3

# Make it available globally
sudo ln -sf ~/.venvs/volatility/bin/vol /usr/local/bin/vol
deactivate
```

**Option B — from source:**

```bash
git clone https://github.com/volatilityfoundation/volatility3.git ~/volatility3
cd ~/volatility3
python3.12 -m pip install --user .

# Make sure ~/.local/bin is on PATH (add to ~/.bashrc if needed)
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc
source ~/.bashrc
```

Verify:

```bash
vol -h 2>&1 | head -3
# Expected: Volatility 3 usage banner
```

Volatility downloads symbol tables on first use to `~/.volatility3/symbols/` — that directory needs to exist and be writable:

```bash
mkdir -p ~/.volatility3/symbols
```

You don't need to skip this on SIFT — it's already set up there.

### 3.5. Node.js (for Claude Code)

Claude Code needs Node.js 18 or newer.

```bash
# Add NodeSource repository for Node.js 20 LTS
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt install -y nodejs

# Verify
node --version
# Expected: v20.x.x
npm --version
# Expected: 10.x or similar
```

---

## 4. Install Claude Code

Claude Code is Anthropic's CLI tool that runs the AI agents. Ojuri spawns Claude Code as subprocesses for each agent.

```bash
sudo npm install -g @anthropic-ai/claude-code
```

Verify:

```bash
claude --version
# Expected: a version number like 2.x.x
```

Authenticate (opens a browser):

```bash
claude /login
```

You need an Anthropic account. If you don't have one, create one at https://console.anthropic.com.

**Cost note:** a typical Ojuri investigation uses **$1-3 in Claude API credit**. If you're using a Claude Pro subscription, those costs may be covered by your subscription's quota. If using pay-as-you-go API access, you pay per token.

---

## 5. Install Ojuri

Now install Ojuri itself.

```bash
# Clone the repository
git clone https://github.com/Dextan-solutions/ojuri.git
cd ojuri

# Create a Python virtual environment so dependencies stay isolated
python3.12 -m venv .venv

# Activate it (do this every new terminal session)
source .venv/bin/activate

# Install Ojuri in editable mode
pip install --upgrade pip
pip install -e .
```

The `-e` flag means "editable" — pip installs from your local source code, and any changes you make to Ojuri's Python files take effect immediately without re-installing. Convenient for development and tweaking.

Verify Ojuri imports:

```bash
python -c "from ojuri.mcp_server import server; print('Ojuri imports OK')"
# Expected: Ojuri imports OK
```

---

## 6. Verify the full installation

Run the unit test suite. This is the comprehensive check that everything is wired correctly.

```bash
cd ~/ojuri
source .venv/bin/activate
python -m pytest -q --deselect tests/integration/test_correlator_e2e.py
```

Expected output:

```
............................................................................. [100%]
191 passed in 6.42s
```

If you see **191 passed**, your installation is good. Skip to [Section 9](#9-whats-next).

If you see failures, the test names tell you what's missing. Common patterns:

| Failed test | What it means | Fix |
|---|---|---|
| `test_registry_*` failures | RegRipper not found | See section 3.1 (`regripper` package) |
| `test_mft_*` failures | MFTECmd not found | See section 3.3 |
| `test_prefetch_*` failures | pyscca not importable | `sudo apt install python3-pyscca` |
| `test_memory_*` failures | Volatility not found | See section 3.4 |
| Path-validator failures | Test fixture issue, not your env | File a bug report — these should always pass |

The integration test (`tests/integration/test_correlator_e2e.py`) is excluded from the default test run because it takes ~12 minutes and requires the real Rocba evidence. You don't need to run it to verify your install.

---

## 7. Environment variables Ojuri respects

Ojuri reads several environment variables to find tools and override defaults. Most users don't need to set any — the defaults work. But if your tools are in non-standard locations, set these:

| Variable | What it controls | Default |
|---|---|---|
| `OJURI_RIP_PL` | Path to the `rip.pl` binary | Searches PATH, then `/usr/local/bin/rip.pl` |
| `OJURI_MFTECMD` | Path to the `MFTECmd` command | Searches PATH |
| `OJURI_VOLATILITY_SYMBOLS` | Where Volatility caches kernel symbols | `~/.volatility3/symbols/` |
| `OJURI_MIN_MEMORY_IMAGE_BYTES` | Minimum size for `--memory-image` pre-flight (bytes) | `104857600` (100 MB) |
| `OJURI_SKIP_MEMORY_PROBE` | Set to `1` to skip the Volatility pre-flight probe | Not set |

To make any of these permanent, add to your `~/.bashrc`:

```bash
export OJURI_VOLATILITY_SYMBOLS=/path/to/your/symbols
```

Then `source ~/.bashrc` or open a new terminal.

---

## 8. Common installation problems

### "Module not found: ojuri"

You forgot to activate the venv:

```bash
cd ~/ojuri
source .venv/bin/activate
```

### "Permission denied" mounting evidence

Mount commands need root. Use `sudo`:

```bash
sudo ./scripts/open_evidence.sh my_case /path/to/image.e01
```

### "ewfmount: command not found"

```bash
sudo apt install -y libewf-utils
```

### MFTECmd "Could not execute because the specified command or file was not found"

The .NET runtime isn't installed. See section 3.2.

### "Volatility couldn't write symbols"

The symbol directory isn't writable. Fix:

```bash
mkdir -p ~/.volatility3/symbols
chmod -R u+w ~/.volatility3/
```

Or override via env var:

```bash
export OJURI_VOLATILITY_SYMBOLS=$HOME/my-symbols
mkdir -p $OJURI_VOLATILITY_SYMBOLS
```

### "Claude Code: not authenticated"

```bash
claude /login
```

If `/login` doesn't open a browser, you may be on a headless server. In that case, run `claude /login` on your local machine, then copy the API key it gives you to the server's `~/.config/claude/`.

### Tests fail with "no module named 'pydantic'"

The Ojuri venv isn't activated, or `pip install -e .` failed. Re-run:

```bash
cd ~/ojuri
source .venv/bin/activate
pip install -e .
```

### npm install fails with EACCES

If installing Claude Code without `sudo` produces permission errors, use sudo:

```bash
sudo npm install -g @anthropic-ai/claude-code
```

Or configure npm to use a user-writable directory:

```bash
mkdir -p ~/.npm-global
npm config set prefix '~/.npm-global'
echo 'export PATH=~/.npm-global/bin:$PATH' >> ~/.bashrc
source ~/.bashrc
npm install -g @anthropic-ai/claude-code
```

### How much disk space do I need?

| Item | Typical size |
|---|---|
| SIFT Workstation VM | 40-60 GB |
| Ojuri repo + venv | ~500 MB |
| Volatility symbol cache | 500 MB - 2 GB (grows over time) |
| A typical disk evidence image | 10-100 GB |
| A typical memory image | 4-32 GB |
| Per-run output directory | 5-50 MB |

Plan for at least **100 GB free** if you'll be analyzing real cases.

---

## 9. What's next

If verification passed, you're ready to investigate. Proceed to:

- [`03-your-first-investigation.md`](03-your-first-investigation.md) — step-by-step walkthrough of running Ojuri on real evidence *(coming soon)*
- [`04-verifying-the-audit-chain.md`](04-verifying-the-audit-chain.md) — using `verify_chain.py` *(coming soon)*
- [`05-understanding-output-files.md`](05-understanding-output-files.md) — what each file in the output directory means *(coming soon)*
- [`06-troubleshooting.md`](06-troubleshooting.md) — common errors during runs (not install) *(coming soon)*

If verification failed, see [Section 8](#8-common-installation-problems) above, then re-run the tests. If you're still stuck, open an issue on GitHub with:

- Your OS and version (`lsb_release -a`)
- The output of `python --version`, `node --version`, `dotnet --version`, `vol -h | head -1`, `rip.pl -h | head -1`
- The pytest output showing which tests failed
