/* Capstone in WebAssembly, loaded on demand. Nothing here is a mock: the
   instructions come out of the bytes you handed it. */
let mod = null;
let ready = false;

export async function engine() {
  if (!mod) mod = await import("./capstone.js");
  if (!ready) { await mod.loadCapstone(); ready = true; }
  return mod;
}

const MODES = {
  x86: (C) => C.CS_MODE_32 | C.CS_MODE_LITTLE_ENDIAN,
  x64: (C) => C.CS_MODE_64 | C.CS_MODE_LITTLE_ENDIAN,
  arm: (C) => C.CS_MODE_ARM | C.CS_MODE_LITTLE_ENDIAN,
  arm64: (C) => C.CS_MODE_ARM | C.CS_MODE_LITTLE_ENDIAN,
};
const ARCHS = {
  x86: (C) => C.CS_ARCH_X86,
  x64: (C) => C.CS_ARCH_X86,
  arm: (C) => C.CS_ARCH_ARM,
  arm64: (C) => C.CS_ARCH_ARM64,
};

export async function disassemble(bytes, opts = {}) {
  const { arch = "x86", address = 0, offset = 0, count = 80, length = 4096 } = opts;
  const m = await engine();
  const C = m.Const;
  const archId = (ARCHS[arch] || ARCHS.x86)(C);
  const modeId = (MODES[arch] || MODES.x86)(C);
  const cs = new m.Capstone(archId, modeId);
  const start = Math.max(0, Math.min(offset, bytes.length));
  const slice = bytes.subarray(start, Math.min(bytes.length, start + length));
  const raw = cs.disasm(slice, { address: address, count: count });
  const v = m.Capstone.version();
  return {
    version: v.major + "." + v.minor,
    arch: arch,
    instructions: raw.map((i) => ({
      address: Number(i.address), size: i.size, bytes: i.bytes, mnemonic: i.mnemonic, opStr: i.opStr,
    })),
  };
}
