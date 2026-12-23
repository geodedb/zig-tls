#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Regenerate fuzz seed corpus files from a Python specification.
# Deterministic: running twice produces byte-identical output.

set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"

python3 - "$here" <<'PY'
import pathlib, struct, sys

here = pathlib.Path(sys.argv[1])

def build_ch(bad_alg: int) -> bytes:
    body = bytearray()
    body += b'\x03\x03'                               # legacy_version
    body += b'\xAA' * 32                              # random
    body += b'\x00'                                   # session_id (len 0)
    body += b'\x00\x02\x13\x01'                       # cipher_suites (TLS_AES_128_GCM_SHA256)
    body += b'\x01\x00'                               # compression_methods

    ext = bytearray()
    # signature_algorithms ext (0x000d): list of [bad_alg, ed25519]
    ext += b'\x00\x0d\x00\x06\x00\x04'
    ext += struct.pack('>H', bad_alg)
    ext += b'\x08\x07'                                # ed25519
    # supported_versions
    ext += b'\x00\x2b\x00\x03\x02\x03\x04'
    # supported_groups
    ext += b'\x00\x0a\x00\x04\x00\x02\x00\x1d'
    # key_share x25519 + 32 bytes
    ext += b'\x00\x33\x00\x26\x00\x24\x00\x1d\x00\x20' + b'\x01' * 32

    body += struct.pack('>H', len(ext)) + bytes(ext)
    return bytes(body)

ch = here / 'client_hello'
ch.mkdir(parents=True, exist_ok=True)
(ch / 'sec057_0x0402.bin').write_bytes(build_ch(0x0402))
(ch / 'sec057_0x0500.bin').write_bytes(build_ch(0x0500))
(ch / 'sec057_0x0701.bin').write_bytes(build_ch(0x0701))

tp = here / 'quic_tp'
tp.mkdir(parents=True, exist_ok=True)

# ----------------------------------------------------------------------
# SEC-058: existing length-overflow seed (kept, byte-identical).
# TP: id=1 (1-byte varint), length = 2^32 (8-byte varint), no value bytes.
# ----------------------------------------------------------------------
(tp / 'sec058_length_overflow.bin').write_bytes(
    bytes([0x01, 0xC0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00])
)

# ----------------------------------------------------------------------
# SEC-062: QUIC transport-parameter fuzz corpus expansion.
#
# Each seed is <= 256 bytes and covers one of:
#   - happy-path encoding for each known param ID (RFC 9000 §18.2)
#   - varint boundary values (max 2^62-1, zero-length, duplicates)
#   - GREASE IDs (31N+27 per RFC 9000 §18.1)
#   - malformed preferred_address layouts
#   - extra length-overflow variants on different IDs
# ----------------------------------------------------------------------

def vi(n: int) -> bytes:
    """Encode QUIC varint (RFC 9000 §16)."""
    if n < 1 << 6:
        return bytes([n])
    if n < 1 << 14:
        return bytes([0x40 | ((n >> 8) & 0x3F), n & 0xFF])
    if n < 1 << 30:
        return bytes([0x80 | ((n >> 24) & 0x3F),
                      (n >> 16) & 0xFF,
                      (n >> 8) & 0xFF,
                      n & 0xFF])
    if n < 1 << 62:
        return bytes([0xC0 | ((n >> 56) & 0x3F),
                      (n >> 48) & 0xFF,
                      (n >> 40) & 0xFF,
                      (n >> 32) & 0xFF,
                      (n >> 24) & 0xFF,
                      (n >> 16) & 0xFF,
                      (n >> 8) & 0xFF,
                      n & 0xFF])
    raise OverflowError('varint out of range')

def tp_entry(pid: int, value: bytes) -> bytes:
    return vi(pid) + vi(len(value)) + value

# Happy-path seeds, one per known param ID (RFC 9000 §18.2).
happy = {
    0x00: b'\x01' * 8,                    # original_destination_connection_id
    0x01: vi(30_000),                     # max_idle_timeout (30s)
    0x02: b'\xAA' * 16,                   # stateless_reset_token (16B)
    0x03: vi(1200),                       # max_udp_payload_size
    0x04: vi(1 << 20),                    # initial_max_data
    0x05: vi(1 << 18),                    # initial_max_stream_data_bidi_local
    0x06: vi(1 << 18),                    # initial_max_stream_data_bidi_remote
    0x07: vi(1 << 18),                    # initial_max_stream_data_uni
    0x08: vi(100),                        # initial_max_streams_bidi
    0x09: vi(100),                        # initial_max_streams_uni
    0x0A: vi(3),                          # ack_delay_exponent
    0x0B: vi(25),                         # max_ack_delay
    0x0C: b'',                            # disable_active_migration (flag)
    0x0E: vi(8),                          # active_connection_id_limit
    0x0F: b'\x02' * 8,                    # initial_source_connection_id
    0x10: b'\x03' * 8,                    # retry_source_connection_id
}
for pid, value in happy.items():
    (tp / f'sec062_happy_{pid:#04x}.bin').write_bytes(tp_entry(pid, value))

# Max-varint value on initial_max_data (RFC 9000 varint ceiling).
max_varint = (1 << 62) - 1
(tp / 'sec062_max_varint_initial_max_data.bin').write_bytes(
    tp_entry(0x04, vi(max_varint))
)

# Zero-length value on a variable-length ID that must reject empty.
(tp / 'sec062_zero_length_reset_token.bin').write_bytes(
    tp_entry(0x02, b'')
)

# Duplicate IDs (RFC 9000 §18 forbids duplicates).
(tp / 'sec062_duplicate_initial_max_data.bin').write_bytes(
    tp_entry(0x04, vi(1024)) + tp_entry(0x04, vi(2048))
)

# GREASE IDs (31N+27): 27, 58, 89, and 27 + 31*1000.
for k in (0, 1, 2, 1000):
    grease_id = 31 * k + 27
    (tp / f'sec062_grease_{grease_id:x}.bin').write_bytes(
        tp_entry(grease_id, b'\xDE\xAD\xBE\xEF')
    )

# Extra length-overflow variant — initial_max_streams_bidi claims 2^32 bytes.
(tp / 'sec062_length_overflow_max_streams_bidi.bin').write_bytes(
    vi(0x08) + bytes([0xC0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00])
)

# Malformed preferred_address (id=0x0D).
# Legal layout: 4B ipv4 + 2B port + 16B ipv6 + 2B port + 1B cid_len + cid + 16B reset_token
# Variant 1: cid_len claims 255 but only 4 bytes follow.
truncated_pa = (
    b'\x01\x02\x03\x04'                    # ipv4
    + b'\x01\xBB'                          # port
    + b'\x20\x01' + b'\x00' * 14           # ipv6
    + b'\x01\xBB'                          # port
    + b'\xFF'                              # cid_len (claims 255)
    + b'\x11' * 4                          # only 4B follow
    + b'\xCC' * 16                         # reset_token
)
(tp / 'sec062_preferred_address_truncated.bin').write_bytes(
    tp_entry(0x0D, truncated_pa)
)

# Variant 2: Total body shorter than fixed fields require.
short_pa = b'\x01\x02\x03\x04' + b'\x01\xBB'  # only ipv4+port
(tp / 'sec062_preferred_address_short.bin').write_bytes(
    tp_entry(0x0D, short_pa)
)

# ----------------------------------------------------------------------
# SEC-083: seeds for the parsers that had none, replayed by
# tests/fuzz/parser_replay.zig. X.509 and OCSP also replay the DER fixtures
# in tests/test_certs. `overflow_*` seeds carry a length close to its type's
# maximum.
# ----------------------------------------------------------------------

def u16(n: int) -> bytes:
    return struct.pack('>H', n)

def u24(n: int) -> bytes:
    return struct.pack('>I', n)[1:]

def ext(kind: int, data: bytes) -> bytes:
    return u16(kind) + u16(len(data)) + data

def write(parser: str, name: str, data: bytes) -> None:
    (here / parser).mkdir(parents=True, exist_ok=True)
    (here / parser / f'{name}.bin').write_bytes(data)

# ClientHello (body), RFC 8446 section 4.1.2. Kept out of client_hello, which
# feeds the golden error traces.
def client_hello(extra: bytes) -> bytes:
    exts = (ext(0x002b, b'\x02\x03\x04') + ext(0x000a, b'\x00\x02\x00\x1d')
            + ext(0x0033, u16(36) + b'\x00\x1d\x00\x20' + b'\x01' * 32) + extra)
    return b'\x03\x03' + b'\xAA' * 32 + b'\x00\x00\x02\x13\x01\x01\x00' + u16(len(exts)) + exts

write('client_hello_overflow', 'overflow_server_name', client_hello(ext(0x0000, b'\x00\x03\x00\xff\xfb')))
write('client_hello_overflow', 'overflow_signature_algorithms', client_hello(ext(0x000d, b'\xff\xfe')))
write('client_hello_overflow', 'overflow_alpn', client_hello(ext(0x0010, b'\xff\xfe')))
write('client_hello_overflow', 'overflow_psk_identities',
      client_hello(ext(0x002d, b'\x01\x01') + ext(0x0029, b'\xff\xfe')))

# ServerHello (framed, fed to a client Context), RFC 8446 section 4.1.3.
def server_hello(sid: bytes, exts: bytes) -> bytes:
    body = (b'\x03\x03' + b'\xAA' * 32 + bytes([len(sid)]) + sid + b'\x13\x01\x00'
            + u16(len(exts)) + exts)
    return b'\x02' + u24(len(body)) + body

sh_exts = ext(0x002b, b'\x03\x04') + ext(0x0033, b'\x00\x1d\x00\x20' + b'\x09' + b'\x00' * 31)
write('server_hello', 'valid', server_hello(b'', sh_exts))
write('server_hello', 'duplicate_unknown_extension',
      server_hello(b'', sh_exts + ext(0x8a8a, b'') * 2))
write('server_hello', 'session_id_echo', server_hello(b'\xDE\xAD\xBE\xEF', sh_exts))

# EncryptedExtensions (body), RFC 8446 section 4.3.1.
def encrypted_extensions(exts: bytes) -> bytes:
    return u16(len(exts)) + exts

ee_exts = ext(0x0010, b'\x00\x03\x02h3') + ext(0x0039, b'\x01\x02\x75\x30')
write('encrypted_extensions', 'valid', encrypted_extensions(ee_exts))
write('encrypted_extensions', 'duplicate_extension', encrypted_extensions(ext(0x8a8a, b'') * 2))
write('encrypted_extensions', 'forbidden_key_share', encrypted_extensions(ext(0x0033, b'\x00')))
write('encrypted_extensions', 'overflow_block', b'\xff\xfe')
write('encrypted_extensions', 'overflow_alpn_list', encrypted_extensions(ext(0x0010, b'\xff\xfe')))
write('encrypted_extensions', 'overflow_alpn_name', encrypted_extensions(ext(0x0010, b'\x00\x01\xfd')))

# SignedCertificateTimestampList without its outer length, RFC 6962 section 3.3.
def sct(version: int = 0, sig_len: int = 8) -> bytes:
    body = (bytes([version]) + b'\x5A' * 32 + struct.pack('>Q', 1_700_000_000_000) + b'\x00\x00'
            + b'\x04\x03' + u16(sig_len) + b'\x30' * 8)
    return u16(len(body)) + body

write('sct', 'valid_two', sct() * 2)
write('sct', 'unknown_version', sct(version=1))
write('sct', 'overflow_signature', sct(sig_len=0xffff))

# Certificate (body), RFC 8446 section 4.4.2. The certificates are opaque here.
def certificate(*entries: bytes) -> bytes:
    return b'\x00' + u24(sum(map(len, entries))) + b''.join(entries)

def entry(der: bytes, exts: bytes) -> bytes:
    return u24(len(der)) + der + u16(len(exts)) + exts

stapled = ext(0x0005, b'\x01' + u24(5) + b'\x30\x03\x0a\x01\x00') + ext(0x0012, u16(len(sct())) + sct())
write('certificate', 'valid_stapled', certificate(entry(b'\x30\x01\x00', stapled), entry(b'\x30\x00', b'')))
write('certificate', 'duplicate_extension', certificate(entry(b'\x30\x00', ext(0x8a8a, b'') * 2)))
write('certificate', 'overlong_list', b'\x00' + u24(0xffffff) + entry(b'\x30\x00', b''))
write('certificate', 'overflow_sct_list', certificate(entry(b'\x30\x00', ext(0x0012, b'\xff\xfe'))))

# CertificateVerify (body), RFC 8446 section 4.4.3.
write('certificate_verify', 'valid_ed25519', b'\x08\x07' + u16(64) + b'\x11' * 64)
write('certificate_verify', 'unknown_scheme', b'\x7a\x7a' + u16(4) + b'\x11' * 4)
write('certificate_verify', 'truncated_signature', b'\x08\x07' + u16(64) + b'\x11' * 63)
write('certificate_verify', 'overflow_signature', b'\x08\x07\xff\xfc')

# DER, for x509.parseCert and ocsp.validateStapledResponse.
write('x509', 'overflow_length', b'\x30\x88' + b'\xff' * 8)
write('x509', 'indefinite_length', b'\x30\x80\x30\x00\x00\x00')
write('ocsp', 'try_later', b'\x30\x03\x0a\x01\x03')
write('ocsp', 'overflow_length', b'\x30\x88' + b'\xff' * 8)

print(f'wrote seeds under {here}')
PY
