// Loads the shared Rust domain logic (platform/domain) compiled to wasm.

export type DomainResult<T> = { ok: T } | { error: string };

export interface Domain {
  call<T = unknown>(op: string, input: unknown): DomainResult<T>;
}

interface Exports {
  memory: WebAssembly.Memory;
  ft_alloc(len: number): number;
  ft_free(ptr: number, capacity: number): void;
  ft_call(opPtr: number, opLen: number, inPtr: number, inLen: number): number;
}

export function createDomain(module: WebAssembly.Module): Domain {
  const exports = new WebAssembly.Instance(module, {}).exports as unknown as Exports;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const put = (bytes: Uint8Array) => {
    const ptr = exports.ft_alloc(bytes.length);
    new Uint8Array(exports.memory.buffer, ptr, bytes.length).set(bytes);
    return ptr;
  };
  return {
    call<T>(op: string, input: unknown): DomainResult<T> {
      const opBytes = encoder.encode(op);
      const inBytes = encoder.encode(JSON.stringify(input));
      const opPtr = put(opBytes);
      const inPtr = put(inBytes);
      const outPtr = exports.ft_call(opPtr, opBytes.length, inPtr, inBytes.length);
      const length = new DataView(exports.memory.buffer).getUint32(outPtr, true);
      const text = decoder.decode(new Uint8Array(exports.memory.buffer, outPtr + 4, length));
      exports.ft_free(opPtr, opBytes.length);
      exports.ft_free(inPtr, inBytes.length);
      exports.ft_free(outPtr, length + 4);
      return JSON.parse(text) as DomainResult<T>;
    },
  };
}
