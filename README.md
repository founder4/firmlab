# FirmLab

[![CI](https://github.com/founder4/firmlab/actions/workflows/ci.yml/badge.svg)](https://github.com/founder4/firmlab/actions/workflows/ci.yml)

**Give it a firmware image and see what is inside, and how much of each finding is proven.** It unpacks the image, looks
for passwords, keys and known vulnerabilities, and can run parts of it in emulation. It is a web workbench that runs on
your own machine, with Docker.

[Guía en español](README.es.md)

> Use it only with firmware and devices that are yours or that you are authorised to test.

## What it looks like
This is [OWASP IoTGoat](https://github.com/OWASP/IoTGoat), a router firmware made vulnerable on purpose to practise with,
after the first few stages:

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/findings-dark.png">
  <img src=".github/assets/findings-light.png" alt="Findings table for IoTGoat: each row has a severity, a finding and a proof state">
</picture>
</p>

The column on the right is the important one:
- **Static-confirmed:** it is in the bytes. `root` has its password stored with an old, weak hash.
- **Needs reproduction:** a lead. That BusyBox version has 19 published CVEs, but nobody has checked yet whether they can be
  reached on this device.
- **Confirmed (emulated):** it ran in the sandbox. It proves nothing about the physical device.
- **Blocked (platform):** the question could not be asked. Here, there were no YARA rules to scan with.

What went wrong is there too: the passwords were not recovered, and the full boot did not start.

And this is the image itself, from the first byte to the last. The line is the entropy, and the band below, what each part is:

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/map-dark.png">
  <img src=".github/assets/map-light.png" alt="Entropy of the IoTGoat image over a band that marks executables, kernel and file systems">
</picture>
</p>

## Why not just run binwalk and the rest by hand
- **It separates facts from leads.** A component with a CVE is not yet a hole in the device, and each row says how far it has
  been proven. The state is decided by code, never by an AI model.
- **It says what it did not look at.** An empty list does not mean a clean firmware: a notice tells you which stages have not
  run.
- **The tools come installed.** binwalk, Ghidra, radare2, QEMU, Renode, syft, grype, angr and others, in one Docker image and
  with their results in one place.
- **The firmware stays on your machine.** What does go out, and how to turn it off, is in
  [What leaves your machine](#what-leaves-your-machine).

## Install
You need **Docker** with Compose, on an amd64 or arm64 machine. There are two versions:

| | Light | Full |
|---|---|---|
| **What it does** | Reads the image without unpacking it: type of device, architecture, structure, entropy and strings | Everything on this page |
| **Size** | 430 MB | 12 GB |
| **Building it** | Under a minute, once the base image is downloaded | About 10 minutes here; it depends on your connection |

**1. Get the code:**
```bash
git clone https://github.com/founder4/firmlab.git && cd firmlab
```

**2. Start the light version**, if you only want a first look:
```bash
docker compose up -d --build
```

**Or build the full one.** You only repeat the first command when the tools change:
```bash
docker build -f Dockerfile.tools -t firmlab-tools .
docker build -f Dockerfile.firmware -t firmlab-firmware .
```
In `docker-compose.yml`, change `image: firmlab:latest` to `image: firmlab-firmware`, and start it **without `--build`**,
which would replace it with the light one:
```bash
docker compose up -d
```

**3. Open <http://127.0.0.1:8799>** and drop a firmware image in. If you have none at hand, use
[IoTGoat](https://github.com/OWASP/IoTGoat/releases/download/v1.0/IoTGoat-raspberry-pi2.img) (33 MB).

**4. With the full version, open _Autonomous scan_ and press _Run autonomous scan_.** It picks the stages that fit that type of
device and runs them in order. With IoTGoat it took 6 minutes here and left 183 findings: 48 that are in the bytes, 103 leads
and 32 it could not check.

## What it does
| Task | How |
|---|---|
| **Identify** | Type of device, architecture, microcontroller, structure and entropy, on upload |
| **Unpack** | SquashFS, JFFS2, UBIFS, CramFS and cpio, with a second attempt at what binwalk leaves behind |
| **Look for secrets** | Passwords, private keys, certificates and tokens. It also tries the strings of the image against its own password hashes |
| **Look for known vulnerabilities** | List of components, with their CVEs from OSV, NVD and CISA KEV |
| **Study the programs** | Protections, dangerous functions, decompiling with Ghidra, symbolic execution with angr and fuzzing with AFL++ |
| **Emulate** | One program, a service, the whole system, or a microcontroller with Renode. It shows the exact command before running it |
| **UEFI** | chipsec and FwHunt, without running the image |
| **Compare** | Two versions of a firmware, and which passwords or components are repeated in other images you have |
| **Report** | An HTML report, and a draft in Markdown to notify the vendor. It never sends it |
| **Capture** | Firmware from an update over the network, Bluetooth or Zigbee. Off by default |

The interface is in English and Spanish.

## What each proof state means
| State | What you can say |
|---|---|
| `static_confirmed` | It is in the bytes: a key, a weak hash, a vulnerable version. That does not make it exploitable |
| `confirmed_in_emulation` | It happened when running a part in the sandbox |
| `confirmed_full_system` | It happened with the whole system started in emulation |
| `needs_runtime_reproduction` | It is a lead: do not report it as a bug |
| `blocked_by_platform` | It could not be checked here. It is not a "no" |
| `blocked_by_security` | A protection stopped it |
| `false_positive` | Checked and dismissed |

## Use it from your AI agent
FirmLab includes an [MCP](https://modelcontextprotocol.io) server with 19 tools. With FirmLab running, in Claude Code:
```bash
claude mcp add firmlab -- docker exec -i firmlab-firmlab-1 node /app/apps/api/dist/mcp/server.js
```
`firmlab-firmlab-1` is the name that Compose gives the container; `docker ps` shows yours. Then ask, for example: "What has
FirmLab found in IoTGoat, and which part is only a lead?"

Each answer includes the proof state and what has not been examined.

## What leaves your machine
| What | Where to | By default |
|---|---|---|
| Names and versions of components | OSV and NVD, when you run a scan | **On.** `FIRMLAB_RESEARCH=0` turns it off |
| Nothing: it only downloads | The CISA KEV list and grype's vulnerability database | **On**, with the same setting |
| Password hashes without salt | nitrxgen.net and weakpass.com | Off |
| Findings, file names and data about the programs | The AI provider you choose, for the built-in agent | Off |
| What your own agent reads through MCP | Your agent's provider | Only if you add it |

The firmware file itself is not sent in any of them. And the firmware you start in full emulation has no way out to the
internet, unless you allow it with `FIRMLAB_EMU_ISOLATE=0`.

## Settings
Environment variables, all optional. They go in `docker-compose.yml`, under `environment`:

| Variable | What for | Default |
|---|---|---|
| `FIRMLAB_RESEARCH` | Look up vulnerabilities on the internet | On |
| `FIRMLAB_HASH_LOOKUP` | Look up password hashes online. It also needs `FIRMLAB_RESEARCH=1` written out | Off |
| `FIRMLAB_AGENT` | Built-in AI agent. It asks you before emulating anything | Off |
| `FIRMLAB_LLM_PROVIDER` · `FIRMLAB_LLM_API_KEY` | Provider for that agent (`deepseek`, `openai` or `anthropic`) and its key | `deepseek`, no key |
| `FIRMLAB_CAPTURE` | Capture of updates from real devices | Off |
| `FIRMLAB_EMU_ISOLATE` | Cut the emulated firmware off from the internet | On |
| `FIRMLAB_YARA_RULES` | YARA rule files, separated by `:` | The ones in [Good to know](#good-to-know) |
| `FIRMLAB_MAX_UPLOAD` | Largest image, in bytes | 500 MB |
| `FIRMLAB_MAX_IMAGE_AGE_DAYS` · `FIRMLAB_MAX_DATA_BYTES` | Delete old images by age or total size | 0: never |

Some can also be changed in the web, in Settings. **What you save there wins** over the variable.

## Good to know
- **There is no login.** That is why it only answers on `127.0.0.1`. To use it from other machines, put a proxy with
  authentication in front; do not open the port.
- **Emulating is running someone else's code.** It has limits on time, memory and network, but it can see the files in the
  container. If you do not trust an image, use a machine you can throw away.
- **Full boot fails often.** In the last round of tests it started on 3 of 7 devices. When it does not start, that says nothing about
  the firmware.
- **Your images and findings are in a Docker volume.** `docker compose down` keeps them; with `-v`, it deletes them.
- **YARA comes without rules.** This adds some 5,100 from [YARA Forge](https://yarahq.github.io), each with its own licence, while
  FirmLab is running:
  ```bash
  scripts/sync-yara-corpus.sh /tmp/yara-rules
  docker compose cp /tmp/yara-rules/. firmlab:/data/yara-rules
  ```

## Status
It is a personal project in active development.

| | |
|---|---|
| **Tried on 27 December 2026** | On a Mac with an ARM processor, from a clean copy of the code. With IoTGoat: the whole autonomous scan, the YARA rules, one program in emulation, and the MCP server |
| **Tried before, with real firmware** | Images of routers, cameras and other devices, with full boot on three TP-Link routers: WR940N, WDR3600 and MR3220 |
| **Automated tests** | More than 5,200. They pass on macOS and Linux |
| **Not tried lately** | The full version on amd64, capture with real devices and the built-in agent |

What is missing is in the [backlog](docs/BACKLOG.md) (in Spanish), and what it covers of the OWASP firmware testing guides, in
[METHODOLOGY-GAPS.md](docs/METHODOLOGY-GAPS.md).

## Contributing
[CONTRIBUTING.md](CONTRIBUTING.md) explains how it works inside, how to start it without Docker and how to run the tests.
Problems and results with other firmware are welcome in the [issues](https://github.com/founder4/firmlab/issues). Remove keys,
passwords and serial numbers first.

## Licence
[GPL-3.0-or-later](LICENSE). The tools inside the full image keep their own licences.
