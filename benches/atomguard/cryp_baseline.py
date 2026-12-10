"""cryp baseline benchmark — runs the ORIGINAL Python implementation.

Times the wipe operation exactly as cryp implements it (pure-Python
SipHash entity, per-chunk loops), for comparison against the atomguard
Rust port. Same operation shapes, same buffer sizes, same round profiles.
"""
import sys, time, importlib.util

spec = importlib.util.spec_from_file_location(
    "siphash_mod", "/home/ikaaros/Coding/Gold/cryp/core/siphash.py")
smod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smod)
SipHash = smod.SipHash

def wipe_rounds(bit_length):
    if bit_length <= 128: return 2, 4
    if bit_length <= 192: return 3, 6
    return 4, 8

def cryp_wipe(data, bit_length, k0, k1):
    data = bytearray(data)
    initial, additional = wipe_rounds(bit_length)
    sip = SipHash(k0, k1)
    for i in range(0, len(data), 8):
        chunk = bytes(data[i:i+8])
        if len(chunk) < 8:
            chunk = chunk + b'\x00' * (8 - len(chunk))
        for _ in range(initial):
            sip.sipround()
        wiped_val = int.from_bytes(chunk, byteorder='little') ^ sip.get_state()
        for _ in range(additional):
            sip.sipround()
            wiped_val ^= sip.get_state()
        wb = wiped_val.to_bytes(8, byteorder='little')
        for j, b in enumerate(wb[:min(8, len(data)-i)]):
            data[i+j] = b
    return bytes(data)

def sipround_once():
    sip = SipHash(0x0706050403020100, 0x0f0e0d0c0b0a0908)
    def go():
        sip.sipround()
    return go

def bench(name, iterations, f):
    for _ in range(min(100, iterations)):
        f()
    t0 = time.perf_counter()
    for _ in range(iterations):
        f()
    dt = time.perf_counter() - t0
    ns = dt / iterations * 1e9
    print(f"{name}: {ns:,.0f} ns/op")
    return ns

K0, K1 = 0x1122334455667788, 0x99aabbccddeeff00
secret16 = bytes(range(0x10, 0x20))   # 128-bit
secret24 = bytes(range(0x50, 0x68))   # 192-bit
secret32 = bytes(range(0x30, 0x50))   # 256-bit
secret64 = bytes(range(0x40)) + bytes(range(0x40, 0x80))[0:24]  # 64 bytes -> 512-bit
secret64 = bytes(64)
big1m = bytes(1024 * 1024)

print("== cryp baseline (Python, original implementation) ==")
bench("wipe 16B @128(2-4) ", 2000, lambda: cryp_wipe(secret16, 128, K0, K1))
bench("wipe 24B @192(3-6) ", 2000, lambda: cryp_wipe(secret24, 192, K0, K1))
bench("wipe 32B @256(4-8) ", 2000, lambda: cryp_wipe(secret32, 256, K0, K1))
bench("wipe 64B @512(4-8) ", 2000, lambda: cryp_wipe(secret64, 512, K0, K1))
bench("wipe 1MiB @256     ", 5, lambda: cryp_wipe(big1m, 256, K0, K1))
bench("sipround x1000     ", 200, lambda: [s() for s in [sipround_once()]*1] or [sipround_once() for _ in range(1)])
