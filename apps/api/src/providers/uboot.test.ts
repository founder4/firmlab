import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as core from '@firmlab/core';
import { afterAll, describe, expect, it, vi } from 'vitest';
import {
  auditBootEnv,
  auditLoaderDerivedKey,
  findEnvBlock,
  parseUbootEnv,
  readBootScript,
  runUbootAnalysis,
} from './uboot.js';

// Pass-through spy so a test can count how often the loader recipe scan walks the prefix; behaviour is unchanged.
vi.mock('@firmlab/core', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@firmlab/core')>();
  return { ...actual, detectLoaderDerivedKeyInBytes: vi.fn(actual.detectLoaderDerivedKeyInBytes) };
});

/**
 * The Tenda camera's environment, copied verbatim out of the deployed corpus
 * (`/data/images/75976cfa/Tenda-Camera.bin`, 53 variables, 0 malformed entries). It is the board that forced this
 * whole feature: `bootcmd` runs `boot_normal`, which re-sets `bootargs` to a line the stored variable does not
 * carry — and it does it with `env set` rather than `setenv`, and through a `${mtdparts1}` the board does not have.
 */
const TENDA_VARS: Record<string, string> = {
  bootdelay: '1',
  loadaddr: '0x81000000',
  sf_hz: '66000000',
  console: 'ttySAK0,115200n8',
  mtd_root: '/dev/mtdblock3',
  rootfstype: 'jffs2',
  init: '/sbin/init',
  mem: 'mem=64M',
  memsize: 'memsize=64M',
  mtdparts:
    'mtdparts=spi0.0:320k(boot),2112k(kernel),64k(dtb),5120k(rootfs),7616k(user),320K(custom),768K(config),64K(encrypt),16384K@0(all)',
  bootargs: 'console=${console} root=${mtd_root} rootfstype=${rootfstype} init=${init} ',
  read_kernel: 'sf probe 0:0 ${sf_hz} 0; sf read ${loadaddr} 0x00050000 0x00210000',
  read_dtb: 'sf probe 0:0 ${sf_hz} 0; sf read 0x81008000 0x00260000 0x00010000;fdt addr ${fdtcontroladdr}',
  boot_normal:
    'env set bootargs console=${console} root=${mtd_root} rootfstype=${rootfstype} init=${init} ${mtdparts}${mtdparts1} ${mem} ${memsize};run read_dtb; run read_kernel; bootm ${loadaddr} - 0x81008000',
  bootcmd: 'run boot_normal',
  // Real, and the reason this is a WALK rather than a scan for `setenv bootargs`: this board also stores a second
  // assignment (note the `ro` and the different `mem`) in a variable nothing runs. Grepping the environment would
  // have reported it as a reachable command line.
  setcmd: 'setenv bootargs console=${console} root=${mtd_root} rootfstype=${rootfstype} ro init=${init} mem=${memsize}',
};

/** Build a NUL-separated `key=value` entry region ending in the terminating double-NUL. */
function entries(...kv: string[]): Buffer {
  return Buffer.from(`${kv.join('\0')}\0\0`, 'ascii');
}

// A realistic env: a bad kernel command line (drops to a root shell + exposes a serial console), an interruptible
// autoboot, and a plain (non-network) bootcmd.
const ENV_ENTRIES = entries(
  'bootcmd=bootm 0x8000',
  'bootargs=console=ttyS0,115200 root=/dev/mtdblock2 init=/bin/sh',
  'bootdelay=3',
);

// A plain-store env blob: 4 zero CRC bytes + the entries (the canonical shape from the task).
const ENV_BLOB = Buffer.concat([Buffer.alloc(4, 0), ENV_ENTRIES]);

describe('parseUbootEnv', () => {
  it('extracts every key=value entry past the 4-byte CRC header', () => {
    const { vars, entryCount } = parseUbootEnv(ENV_BLOB);
    expect(entryCount).toBe(3);
    expect(vars.bootcmd).toBe('bootm 0x8000');
    expect(vars.bootargs).toBe('console=ttyS0,115200 root=/dev/mtdblock2 init=/bin/sh');
    expect(vars.bootdelay).toBe('3');
  });

  it('handles a redundant-env store (one flags byte after the CRC) via the offset-5 path', () => {
    // Non-zero binary CRC (0x12345678) + a 0x01 flags byte, then the entries.
    const redundant = Buffer.concat([Buffer.from([0x12, 0x34, 0x56, 0x78, 0x01]), ENV_ENTRIES]);
    const { vars, entryCount } = parseUbootEnv(redundant);
    expect(entryCount).toBe(3);
    expect(vars.bootcmd).toBe('bootm 0x8000');
    expect(vars.bootdelay).toBe('3');
  });

  it('tolerates a header-less ASCII block (offset-0 path)', () => {
    const { vars } = parseUbootEnv(ENV_ENTRIES);
    expect(vars.bootargs).toContain('init=/bin/sh');
  });

  // The count is what licenses reading an ABSENT variable as "the board does not have it" rather than "we could
  // not read it" — a distinction the assembled Tenda line depends on, since it references a `mtdparts1` that
  // genuinely is not there.
  it('counts the entries it refused, so a clean decode can be told from a lossy one', () => {
    expect(parseUbootEnv(ENV_BLOB).malformedEntries).toBe(0);
    const lossy = Buffer.concat([Buffer.alloc(4, 0), Buffer.from('bootcmd=bootm\0not-an-entry\0\0', 'ascii')]);
    expect(parseUbootEnv(lossy).malformedEntries).toBe(1);
  });
});

describe('auditBootEnv', () => {
  it('flags an init=/bin/sh boot-args root shell as HIGH / needs_runtime_reproduction', () => {
    const { vars } = parseUbootEnv(ENV_BLOB);
    const f = auditBootEnv(vars).find((d) => d.kind === 'uboot-root-shell');
    expect(f?.severity).toBe('high');
    expect(f?.proofState).toBe('needs_runtime_reproduction');
    expect((f?.evidence as { markers: string[] }).markers).toContain('init=/bin/sh');
  });

  it('flags an interruptible autoboot as MEDIUM / static_confirmed', () => {
    const { vars } = parseUbootEnv(ENV_BLOB);
    const f = auditBootEnv(vars).find((d) => d.kind === 'uboot-autoboot-interruptible');
    expect(f?.severity).toBe('medium');
    expect(f?.proofState).toBe('static_confirmed');
    expect(f?.title).toContain('bootdelay=3');
  });

  it('surfaces an exposed serial console as INFO / static_confirmed', () => {
    const { vars } = parseUbootEnv(ENV_BLOB);
    const f = auditBootEnv(vars).find((d) => d.kind === 'uboot-serial-console');
    expect(f?.severity).toBe('info');
    expect(f?.proofState).toBe('static_confirmed');
  });

  it('flags a network boot path in bootcmd as MEDIUM / needs_runtime_reproduction', () => {
    const f = auditBootEnv({ bootcmd: 'tftpboot 0x8000 uImage; bootm 0x8000' }).find((d) => d.kind === 'uboot-netboot');
    expect(f?.severity).toBe('medium');
    expect(f?.proofState).toBe('needs_runtime_reproduction');
    expect((f?.evidence as { scheme: string }).scheme.toLowerCase()).toBe('tftp');
  });

  it('does not over-claim: a safe env (bootdelay=0, no risky args) yields no findings', () => {
    expect(auditBootEnv({ bootcmd: 'bootm 0x8000', bootdelay: '0' })).toHaveLength(0);
  });
});

describe('readBootScript — the line a bootcmd assembles, read as text and never as an execution', () => {
  it('follows bootcmd → boot_normal on the real Tenda env and reconstructs the assignment it performs', () => {
    const r = readBootScript(TENDA_VARS);
    expect(r.present).toBe(true);
    expect(r.roots).toEqual(['bootcmd']);
    expect(r.variants).toHaveLength(1);
    const only = r.variants[0];
    expect(only?.via).toEqual(['bootcmd', 'boot_normal']);
    // The value is the right-hand side as WRITTEN — still a template, because expansion belongs to the comparison.
    expect(only?.value).toBe(
      'console=${console} root=${mtd_root} rootfstype=${rootfstype} init=${init} ${mtdparts}${mtdparts1} ${mem} ${memsize}',
    );
    expect(only?.conditional).toBe(false);
    // `run read_dtb` / `run read_kernel` both resolve, so nothing was left unfollowed and one line is reachable.
    expect(r.unfollowed).toEqual([]);
    expect(r.ambiguous).toBe(false);
    expect(r.reason).toContain('STATIC read');
  });

  it('does not pick up a `setenv bootargs` sitting in a variable nothing runs', () => {
    // `setcmd` is real and unreachable on this board; only `bootcmd → boot_normal` is walked.
    const values = readBootScript(TENDA_VARS).variants.map((v) => v.value);
    expect(values).toHaveLength(1);
    expect(values[0]).not.toContain(' ro ');
  });

  it('accepts `env set` as well as `setenv`, which is the spelling the Tenda actually uses', () => {
    expect(readBootScript({ bootcmd: 'env set bootargs ro' }).variants[0]?.value).toBe('ro');
    expect(readBootScript({ bootcmd: 'setenv bootargs ro' }).variants[0]?.value).toBe('ro');
    expect(readBootScript({ bootcmd: 'setenv -f bootargs ro' }).variants[0]?.value).toBe('ro');
  });

  it('ignores a setenv of any other variable — only bootargs is a kernel command line', () => {
    expect(readBootScript({ bootcmd: 'setenv bootargs_extra ro; setenv foo bar' }).variants).toEqual([]);
  });

  it('strips the quotes U-Boot strips, so a quoted value is the value', () => {
    expect(readBootScript({ bootcmd: 'setenv bootargs "console=ttyS0 root=/dev/sda1"' }).variants[0]?.value).toBe(
      'console=ttyS0 root=/dev/sda1',
    );
  });

  it('walks preboot as well as bootcmd, because U-Boot runs it first', () => {
    const r = readBootScript({ preboot: 'setenv bootargs ro', bootcmd: 'bootm 0x8000' });
    expect(r.roots).toEqual(['preboot', 'bootcmd']);
    expect(r.variants[0]?.via).toEqual(['preboot']);
  });

  describe('what it refuses to decide', () => {
    it('reports BOTH branches of a conditional rather than picking one', () => {
      const r = readBootScript({
        bootcmd: 'if test ${flag} = 1; then setenv bootargs root=/dev/mtdblock2; else setenv bootargs single; fi',
      });
      expect(r.variants.map((v) => v.value)).toEqual(['root=/dev/mtdblock2', 'single']);
      expect(r.variants.every((v) => v.conditional)).toBe(true);
      expect(r.ambiguous).toBe(true);
      expect(r.reason).toContain('not decidable from these bytes');
      expect(r.reason).toContain('none is presented as the boot');
    });

    it('propagates conditionality through a `run` made inside the conditional', () => {
      const r = readBootScript({
        bootcmd: 'if test ${x} = 1; then run alt; fi',
        alt: 'setenv bootargs ro',
      });
      expect(r.variants[0]?.conditional).toBe(true);
      expect(r.ambiguous).toBe(true);
    });

    it('names a `run` target this environment does not carry instead of assuming it sets nothing', () => {
      const r = readBootScript({ bootcmd: 'run boot_missing' });
      expect(r.unfollowed).toEqual([{ name: 'boot_missing', why: 'undefined' }]);
      expect(r.ambiguous).toBe(true);
      expect(r.reason).toContain('may exist');
    });

    it('terminates on a cycle instead of recursing, and says the walk stopped there', () => {
      const r = readBootScript({ bootcmd: 'run a', a: 'setenv bootargs ro; run b', b: 'run a' });
      expect(r.variants.map((v) => v.value)).toEqual(['ro']);
      expect(r.unfollowed).toEqual([{ name: 'a', why: 'cycle' }]);
      // A cycle re-enters text already read, so nothing was missed — it must NOT read as an incomplete walk.
      expect(r.reason).toContain('no text was missed');
    });

    it('states what the variant bound dropped rather than presenting the first eight as the set', () => {
      const script = Array.from({ length: 11 }, (_, i) => `setenv bootargs root=/dev/mtdblock${i}`).join('; ');
      const r = readBootScript({ bootcmd: script });
      expect(r.variants).toHaveLength(8);
      expect(r.variantsCapped).toBe(true);
      expect(r.reason).toContain('dropped by that bound, not absent');
    });
  });

  describe('no boot script at all behaves exactly as before the reader existed', () => {
    it('reports no script when neither bootcmd nor preboot is set', () => {
      const r = readBootScript({ bootargs: 'console=ttyS0' });
      expect(r.present).toBe(false);
      expect(r.variants).toEqual([]);
      expect(r.ambiguous).toBe(false);
      expect(r.reason).toContain('no `bootcmd` or `preboot`');
    });

    it('reports a bootcmd that sets nothing as exactly that, not as an unread script', () => {
      const r = readBootScript({ bootcmd: 'bootm 0x8000', bootargs: 'console=ttyS0' });
      expect(r.present).toBe(true);
      expect(r.variants).toEqual([]);
      expect(r.ambiguous).toBe(false);
      expect(r.reason).toContain('nothing in the script re-sets the stored command line');
    });
  });
});

describe('auditBootEnv — the assembled line is audited too, without minting the same fact twice', () => {
  it('flags a root shell that exists ONLY in the line the script assembles', () => {
    const f = auditBootEnv({
      bootargs: 'console=ttyS0 root=/dev/mtdblock2',
      bootcmd: 'run boot_rescue',
      boot_rescue: 'setenv bootargs console=ttyS0 init=/bin/sh; bootm',
    }).find((d) => d.kind === 'uboot-root-shell');
    expect(f?.proofState).toBe('needs_runtime_reproduction');
    expect((f?.evidence as { via: string[] }).via).toEqual(['bootcmd', 'boot_rescue']);
    expect(f?.rationale).toContain('not that this board ran it');
  });

  it('does not report the same finding kind twice when both lines answer the same question', () => {
    const kinds = auditBootEnv(TENDA_VARS).map((d) => d.kind);
    expect(kinds.filter((k) => k === 'uboot-serial-console')).toHaveLength(1);
    // The stored line is the one that carried it, so the finding keeps the stored provenance.
    const console = auditBootEnv(TENDA_VARS).find((d) => d.kind === 'uboot-serial-console');
    expect((console?.evidence as { var?: string }).var).toBe('bootargs');
  });

  it('says so when a conditional variant is the one that carries the fact', () => {
    const f = auditBootEnv({
      bootcmd: 'if test ${mode} = rescue; then setenv bootargs init=/bin/sh; fi',
    }).find((d) => d.kind === 'uboot-root-shell');
    expect((f?.evidence as { conditional?: boolean }).conditional).toBe(true);
    expect(f?.rationale).toContain('sits inside a conditional');
  });
});

describe('findEnvBlock', () => {
  it('locates the env block inside a larger image with padding around it', () => {
    const pad = Buffer.alloc(32, 0xff);
    const image = Buffer.concat([pad, ENV_BLOB, pad]);
    const block = findEnvBlock(image);
    expect(block).not.toBeNull();
    const { vars } = parseUbootEnv(block as Uint8Array);
    expect(vars.bootcmd).toBe('bootm 0x8000');
    expect(vars.bootargs).toContain('init=/bin/sh');
    expect(vars.bootdelay).toBe('3');
  });

  it('returns null when the image has no U-Boot env marker', () => {
    expect(findEnvBlock(Buffer.alloc(4096, 0xff))).toBeNull();
  });
});

describe('runUbootAnalysis', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'firmlab-uboot-test-'));
  afterAll(() => fs.rmSync(tmp, { recursive: true, force: true }));

  it('returns found:false honestly on an image with no env', () => {
    const p = path.join(tmp, 'no-env.bin');
    fs.writeFileSync(p, Buffer.alloc(8192, 0xff));
    const res = runUbootAnalysis(p);
    expect(res.available).toBe(true);
    expect(res.found).toBe(false);
    expect(res.varCount).toBe(0);
    expect(res.findings).toHaveLength(0);
    expect(res.reason).toMatch(/No U-Boot environment/i);
  });

  it('finds and audits an env embedded in an image', () => {
    const p = path.join(tmp, 'with-env.bin');
    fs.writeFileSync(p, Buffer.concat([Buffer.alloc(64, 0xff), ENV_BLOB, Buffer.alloc(64, 0xff)]));
    const res = runUbootAnalysis(p);
    expect(res.found).toBe(true);
    expect(res.varCount).toBe(3);
    expect(res.vars.bootargs).toContain('init=/bin/sh');
    expect(res.findings.map((f) => f.kind)).toContain('uboot-root-shell');
    // Nothing was capped and nothing failed to decode, so an absent variable is the board's answer, not ours.
    expect(res.varsComplete).toBe(true);
    // This env's bootcmd sets no bootargs — the reading says that, rather than being absent.
    expect(res.bootScript?.present).toBe(true);
    expect(res.bootScript?.variants).toEqual([]);
  });

  it('surfaces the assembled command line on an image whose bootcmd re-sets bootargs', () => {
    const p = path.join(tmp, 'assembling-env.bin');
    const blob = Buffer.concat([
      Buffer.alloc(4, 0),
      entries(
        'bootcmd=run boot_normal',
        'boot_normal=env set bootargs ${base} ${mem}; bootm',
        'base=ro',
        'mem=mem=64M',
      ),
    ]);
    fs.writeFileSync(p, blob);
    const res = runUbootAnalysis(p);
    expect(res.bootScript?.variants[0]?.via).toEqual(['bootcmd', 'boot_normal']);
    expect(res.bootScript?.variants[0]?.value).toBe('${base} ${mem}');
    expect(res.reason).toContain('re-sets bootargs');
  });
});

/**
 * A loader image mirroring the NexoCam NX-820 U-Boot partition: the decrypt/derive recipe in the rodata strings,
 * followed by a genuine `ENC1` container header (magic + a sane `orig_len` + IV), so the audit sees both the recipe
 * and a real encrypted partition to unlock. `origLen` = 700527 (0x000ab06f), the real kernel partition's length.
 */
function nx820LoaderImage(): Uint8Array {
  // These distant, generic U-Boot/UI-shaped tokens deliberately outrank `Tarlogic-HW-2026` lexically. Proximity
  // must keep the real constant in the provider's narrower 12-candidate display cap.
  const genericUi = Array.from({ length: 14 }, (_, i) => `U-Boot-Menu-${i}`).join('\0');
  const rodata = Buffer.from(
    `${[
      genericUi,
      'X'.repeat(8192),
      'nx_decrypt: bad magic at 0x%lx (not an ENC1 partition)',
      'decrypt an ENC1 firmware partition in place',
      '    - derive the factory AES-128 key and decrypt the ENC1',
      'sha256',
      'NX820-boot',
      'Tarlogic-HW-2026',
    ].join('\0')}\0`,
    'ascii',
  );
  const origLen = 0xab06f;
  const cipherLength = Math.ceil(origLen / 16) * 16;
  const container = Buffer.alloc(32 + cipherLength);
  container.write('ENC1', 0, 'ascii');
  container.writeUInt32LE(origLen, 4);
  let state = 0x8202026;
  for (let i = 32; i < container.length; i++) {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    container[i] = state & 0xff;
  }
  return Buffer.concat([rodata, container]);
}

describe('auditLoaderDerivedKey', () => {
  it('flags a loader that derives its own flash key, as a lead', () => {
    const findings = auditLoaderDerivedKey(nx820LoaderImage(), {
      bootcmd: 'sf read 0x81000000 0x100000 0x400000; nx_decrypt kernel 0x81000000; nx_decrypt rootfs; bootm',
    });
    expect(findings).toHaveLength(1);
    const f = findings[0];
    expect(f?.kind).toBe('bootloader-derived-flash-key');
    expect(f?.severity).toBe('high');
    expect(f?.proofState).toBe('needs_runtime_reproduction'); // a lead, not blocked_by_security
    const ev = f?.evidence as {
      primitive: string;
      candidateConstants: { value: string }[];
      encryptedEvidence: string[];
    };
    expect(ev.candidateConstants.map((c) => c.value)).toContain('Tarlogic-HW-2026');
    expect(ev.candidateConstants.map((c) => c.value)).toContain('NX820-boot');
    expect(ev.encryptedEvidence.join(' ')).toContain('entropy-backed ENC1');
    // The finding must not carry a derived key — only the recipe's verbatim constants.
    expect(JSON.stringify(f)).not.toContain('2210be562c902f9d89049062ddcd8244');
  });

  it('stays silent on a benign bootloader (no recipe)', () => {
    const benign = Buffer.from('bootcmd=bootm 0x8000\0console=ttyS0,115200\0ipaddr=192.168.1.1\0', 'ascii');
    expect(auditLoaderDerivedKey(benign, { bootcmd: 'bootm 0x8000' })).toEqual([]);
  });

  it('does not fire when the recipe is present but the image carries no encrypted partitions', () => {
    // The recipe strings are there, but the only `ENC1` is rodata text (no valid container header) and no bootcmd
    // invokes a decrypt step — so there is nothing to recover and the lead has no target.
    const recipeOnly = Buffer.from(
      'derive the AES-128 key and decrypt the ENC1 partition\0sha256\0NX820-boot\0Tarlogic-HW-2026\0',
      'ascii',
    );
    expect(auditLoaderDerivedKey(recipeOnly, { bootcmd: 'bootm 0x8000' })).toEqual([]);
  });

  it('rejects an ENC1 token in rodata even when following ASCII decodes to a plausible length', () => {
    const rodata = Buffer.from('derive flash key\0sha256\0Vendor-Seed\0not an ENC1\0sf\0boot\0', 'ascii');
    expect(auditLoaderDerivedKey(rodata, { bootcmd: 'bootm 0x8000' })).toEqual([]);
  });

  it('accepts an entropy-backed ENC1 container without relying on a decrypt env variable', () => {
    const findings = auditLoaderDerivedKey(nx820LoaderImage(), { bootcmd: 'bootm 0x8000' });
    expect(findings).toHaveLength(1);
    const evidence = findings[0]?.evidence as { encryptedEvidence: string[]; recipeScan: { complete: boolean } };
    expect(evidence.encryptedEvidence.join(' ')).toContain('entropy-backed ENC1');
    expect(evidence.recipeScan.complete).toBe(true);
  });
});

describe('runUbootAnalysis — loader-key audit precedes the environment precondition', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'firmlab-uboot-loader-test-'));
  afterAll(() => fs.rmSync(tmp, { recursive: true, force: true }));

  it('returns a bounded loader-derived-key lead even when no U-Boot environment is readable', () => {
    const p = path.join(tmp, 'loader-without-env.bin');
    fs.writeFileSync(p, nx820LoaderImage());
    const res = runUbootAnalysis(p);
    expect(res.found).toBe(false);
    expect(res.findings.map((finding) => finding.kind)).toEqual(['bootloader-derived-flash-key']);
    expect(res.loaderKeyAudit).toEqual({
      attempted: true,
      completed: true,
      leadsFound: 1,
      scan: {
        bytesRead: nx820LoaderImage().length,
        totalBytes: nx820LoaderImage().length,
        complete: true,
      },
    });
  });

  it('persists completed empty coverage when incidental ENC1 rodata supplies no container', () => {
    const p = path.join(tmp, 'incidental-enc1.bin');
    fs.writeFileSync(
      p,
      Buffer.from('derive flash key\0sha256\0Vendor-Seed\0not an ENC1 partition\0sf\0boot\0', 'ascii'),
    );
    const res = runUbootAnalysis(p);
    expect(res.found).toBe(false);
    expect(res.findings).toEqual([]);
    expect(res.loaderKeyAudit).toMatchObject({ attempted: true, completed: true, leadsFound: 0 });
    expect(res.loaderKeyAudit?.scan?.complete).toBe(true);
  });

  it('persists completed empty coverage for sha256 beside a valid high-entropy ENC1 container', () => {
    const p = path.join(tmp, 'non-loader-encrypted-blob.bin');
    const image = nx820LoaderImage();
    const containerOffset = Buffer.from(image).lastIndexOf('ENC1', 'ascii');
    const nonLoader = Buffer.concat([Buffer.from('sha256\0', 'ascii'), image.subarray(containerOffset)]);
    fs.writeFileSync(p, nonLoader);
    const res = runUbootAnalysis(p);
    expect(res.found).toBe(false);
    expect(res.findings).toEqual([]);
    expect(res.loaderKeyAudit).toMatchObject({ attempted: true, completed: true, leadsFound: 0 });
    expect(res.loaderKeyAudit?.scan).toEqual({
      bytesRead: nonLoader.length,
      totalBytes: nonLoader.length,
      complete: true,
    });
  });

  it('discloses the four-MiB audit bound on both coverage and a produced lead', () => {
    const p = path.join(tmp, 'bounded-loader.bin');
    const image = Buffer.concat([nx820LoaderImage(), Buffer.alloc(4 * 1024 * 1024, 0xff)]);
    fs.writeFileSync(p, image);
    const res = runUbootAnalysis(p);
    expect(res.loaderKeyAudit?.scan).toEqual({
      bytesRead: 4 * 1024 * 1024,
      totalBytes: image.length,
      complete: false,
    });
    const evidence = res.findings[0]?.evidence as {
      recipeScan: { bytesRead: number; totalBytes: number; complete: boolean };
    };
    expect(evidence.recipeScan).toEqual({
      bytesRead: 4 * 1024 * 1024,
      totalBytes: image.length,
      complete: false,
    });
  });

  it('keeps the loader audit explicit when the image exceeds the 32-MiB read bound', () => {
    const p = path.join(tmp, 'larger-than-read-cap.bin');
    const image = nx820LoaderImage();
    const readCap = 32 * 1024 * 1024;
    const totalBytes = readCap + 1;
    const fd = fs.openSync(p, 'w');
    try {
      fs.writeSync(fd, image, 0, image.length, 0);
      fs.ftruncateSync(fd, totalBytes);
    } finally {
      fs.closeSync(fd);
    }

    const res = runUbootAnalysis(p);
    expect(res.found).toBe(false);
    expect(res.scan).toEqual({ bytesRead: readCap, totalBytes });
    expect(res.reason).toContain('No U-Boot environment in the first 32.0 MB');
    expect(res.reason).toContain('not a statement that the image has no environment block');
    expect(res.findings.map((finding) => finding.kind)).toEqual(['bootloader-derived-flash-key']);
    expect(res.findings[0]?.proofState).toBe('needs_runtime_reproduction');
    expect(res.loaderKeyAudit).toEqual({
      attempted: true,
      completed: true,
      leadsFound: 1,
      scan: {
        bytesRead: 4 * 1024 * 1024,
        totalBytes,
        complete: false,
      },
    });
    // It reads the whole 32 MiB: 0.3 s on its own, over the default 5 s on a busy CI runner.
  }, 30_000);

  it('records an unreadable image as an audit that was not attempted', () => {
    const p = path.join(tmp, 'missing-image.bin');
    expect(fs.existsSync(p)).toBe(false);

    expect(runUbootAnalysis(p)).toEqual({
      available: true,
      found: false,
      varCount: 0,
      vars: {},
      findings: [],
      reason: 'The image could not be read.',
      loaderKeyAudit: {
        attempted: false,
        completed: false,
        leadsFound: 0,
      },
    });
  });

  it('reads and scans the prefix once when an environment is found too, keeping both results separate', () => {
    const p = path.join(tmp, 'loader-with-env.bin');
    const env = Buffer.from('bootcmd=sf read 0x81000000; nx_decrypt kernel; bootm\0bootdelay=0\0\0', 'ascii');
    const image = Buffer.concat([env, nx820LoaderImage()]);
    fs.writeFileSync(p, image);
    const detect = vi.mocked(core.detectLoaderDerivedKeyInBytes);
    detect.mockClear();
    const readSync = vi.spyOn(fs, 'readSync');
    try {
      const res = runUbootAnalysis(p);
      expect(readSync).toHaveBeenCalledTimes(1);
      expect(detect).toHaveBeenCalledTimes(1);
      // Environment contract: parsed from the env block, not inferred from the loader audit.
      expect(res.found).toBe(true);
      expect(res.vars).toMatchObject({ bootdelay: '0' });
      expect(res.scan).toEqual({ bytesRead: image.length, totalBytes: image.length });
      // Loader contract: its own coverage and bounds, and the lead composed with the env's decrypt invocation.
      expect(res.loaderKeyAudit).toEqual({
        attempted: true,
        completed: true,
        leadsFound: 1,
        scan: { bytesRead: image.length, totalBytes: image.length, complete: true },
      });
      const lead = res.findings.find((f) => f.kind === 'bootloader-derived-flash-key');
      const evidence = lead?.evidence as { encryptedEvidence: string[] };
      expect(evidence.encryptedEvidence.join(' ')).toContain('`bootcmd` invokes a partition-decrypt step');
      expect(evidence.encryptedEvidence.join(' ')).toContain('entropy-backed ENC1');
    } finally {
      readSync.mockRestore();
    }
  });
});
