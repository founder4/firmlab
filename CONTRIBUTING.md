# Contributing to FirmLab

How to start it without Docker, how to run the tests, and how it works inside. To install and use it, see the
[README](README.md).

## Start it without Docker
You need **Node 22** or later and **pnpm** (`corepack enable` gives you the right version). The engine is built first,
because the other two parts use it:
```bash
pnpm install
pnpm --filter @firmlab/core build
```
Then, in one terminal, the API on `127.0.0.1:8799`:
```bash
pnpm --filter @firmlab/api build && pnpm dev:api
```
And in another, the web on `127.0.0.1:5174`:
```bash
pnpm dev:web
```
Without Docker, FirmLab uses the tools it finds on your machine and says which ones are missing.

## Before you send a change
```bash
pnpm check    # types
pnpm biome    # lint and format; pnpm biome:fix corrects them
pnpm test     # all the tests
```
To run only some of them, give part of the file name: `pnpm --filter @firmlab/api run test dynprobe`.

The tests do not need binwalk, Ghidra and the rest. What depends on those tools is checked inside the full image, with a run
that unpacks, lists components, looks for secrets and decompiles:
```bash
docker run --rm firmlab-firmware node apps/api/scripts/integration.mjs
```

In issues, tests and examples, do not include keys, passwords or serial numbers from real devices, nor firmware you are not
allowed to share.

## How it is organised
```
packages/core/    the engine: entropy, signatures, structure, strings, file systems and microcontrollers
apps/api/         the server: Fastify and SQLite
  src/routes/     one HTTP module per task
  src/providers/  the analysis stages and the tools they call
  src/agent/      the optional AI agent
  src/research/   lookups on the internet
  src/capture/    capture of updates from real devices
  src/mcp/        the MCP server
apps/web/         the web: React and Vite, in English and Spanish
docs/             design, validation and work notes, part of them in Spanish
```
The engine has no dependencies and works with no tools installed. The steps to add a signature, a tool, a stage or a view are
in the "Adding things" section of [CLAUDE.md](CLAUDE.md).

## How an image goes through it
```mermaid
flowchart LR
    U["Upload"] --> A["Engine<br/>structure, entropy, identity, strings"]
    A --> X["Unpack"]
    X --> S["Components and CVEs"]
    X --> K["Secrets"]
    X --> B["Programs"]
    S & K & B --> F["Findings,<br/>each with its proof state"]
    F --> E["Emulation"]
    E --> F
```
The engine runs on upload and its result is saved, so the views open at once. Everything slow runs as a job, with its log.
Finished jobs survive a restart; the ones that were running are marked as interrupted, and you have to launch them again.

## Proof states
This is the central rule of the project: **a finding never says more than its evidence.** Code decides the state, never a
model.

```mermaid
stateDiagram-v2
    direction LR
    [*] --> needs_runtime_reproduction: a lead
    needs_runtime_reproduction --> static_confirmed: it is in the bytes
    needs_runtime_reproduction --> confirmed_in_emulation: reproduced in the sandbox
    confirmed_in_emulation --> confirmed_full_system: reproduced with the whole system started
    needs_runtime_reproduction --> blocked_by_platform: it cannot be checked here
    needs_runtime_reproduction --> blocked_by_security: a protection stops it
    needs_runtime_reproduction --> false_positive: the evidence denies it
```
A change that adds findings has to give each one its state, and say so when a stage could not run. "Nothing found" and "not
looked at" are different answers.

## Emulation
Before running anything, FirmLab looks at the architecture, the unpacked files and the emulators available, and offers only what
can run. Each way has a ceiling on what it can prove:

| Firmware | How it runs | The most it can prove |
|---|---|---|
| Linux, one program | QEMU in user mode | `confirmed_in_emulation` |
| Linux, one service | `chroot`, with NVRAM emulated by libnvram | `confirmed_in_emulation` |
| Linux, whole system | QEMU with a FirmAE kernel | `confirmed_full_system` |
| Microcontroller | Renode, with the platform that matches the chip | `confirmed_in_emulation` |
| None of these | It is not run | `static_confirmed` |

If it does not recognise the microcontroller, it stops instead of trying one at random.

## The optional AI agent
The steps are fixed code. The model only chooses: what to look at first, which program to emulate and whether a path deserves a
test. What it proposes is a lead until code checks it.

```mermaid
flowchart LR
    T["Choose what to look at<br/>(model)"] --> X["Unpack<br/>(code)"]
    X --> P["Choose program<br/>and way to run it<br/>(model)"]
    P --> G{"You approve?"}
    G -->|yes| E["Emulate<br/>(code)"]
    E --> Z["Propose weak points<br/>(model)"]
    Z --> S["Summary with sources<br/>(model)"]
```
It stops at the first limit it reaches: steps, tokens, dollars or time. You can approve one program, all of them, or
future sessions as well, in Settings or with `FIRMLAB_AGENT_PREAPPROVE=1`.

## More detail
| Document | About |
|---|---|
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Layers, decisions and data model |
| [AGENT-DESIGN.md](docs/AGENT-DESIGN.md) | The agent (partly in Spanish) |
| [CAPTURE-DESIGN.md](docs/CAPTURE-DESIGN.md) | Capture over the network, Bluetooth and Zigbee |
| [METHODOLOGY-GAPS.md](docs/METHODOLOGY-GAPS.md) | What it covers of the OWASP guides, and what it leaves out on purpose |
| [CORPUS-VALIDATION.md](docs/CORPUS-VALIDATION.md) | Which firmware it is validated with (partly in Spanish) |
| [ROADMAP.md](docs/ROADMAP.md) · [BACKLOG.md](docs/BACKLOG.md) | What has been done and what is missing (in Spanish) |
