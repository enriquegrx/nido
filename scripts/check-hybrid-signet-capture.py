#!/usr/bin/env python3
"""Verify a capture of Nido's own loopback SOCKS port in an isolated Signet test.

Requires a classic Ethernet PCAP (-i lo -s 0), the raw block from an independent
Signet node, and the hex transaction supplied to sendrawtransaction. Only the
two directions of complete local SOCKS connections are considered.
"""
import argparse
from collections import defaultdict
import hashlib
import ipaddress
import json
from pathlib import Path
import struct


def double_sha(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def segments(path, port):
    flows = []
    active = {}
    with path.open('rb') as stream:
        magic = stream.read(4)
        endian = {bytes.fromhex(key): value for key, value in (
            ('d4c3b2a1', '<'), ('4d3cb2a1', '<'), ('a1b2c3d4', '>'), ('a1b23c4d', '>'),
        )}.get(magic)
        if not endian or struct.unpack(endian + 'HHIIII', stream.read(20))[-1] != 1:
            raise ValueError('Expected a classic Ethernet PCAP from the test namespace')
        while header := stream.read(16):
            _, _, n, original = struct.unpack(endian + 'IIII', header)
            if n > 262144 or n != original:
                raise ValueError('Expected a full packet from the fixture capture')
            packet = stream.read(n)
            if len(packet) != n:
                raise ValueError('Truncated PCAP; capture with -s 0')
            if packet[12:14] != b'\x08\x00':
                continue
            ip = packet[14:]
            if ip[9] != 6 or ip[12:16] != b'\x7f\x00\x00\x01' or ip[16:20] != ip[12:16]:
                continue
            tcp = ip[4 * (ip[0] & 15):int.from_bytes(ip[2:4], 'big')]
            src, dst, seq = struct.unpack_from('>HHI', tcp)
            if port not in (src, dst):
                continue
            incoming = src == port
            client = dst if incoming else src
            syn = bool(tcp[13] & 2)
            if syn and not incoming and not tcp[13] & 16:
                if client not in active or active[client][0][0] != seq:
                    flow = ([seq, []], [None, []])
                    active[client] = flow
                    flows.append(flow)
            if client not in active:
                continue
            side = active[client][incoming]
            if syn:
                side[0] = seq
            data = tcp[4 * (tcp[12] >> 4):]
            if data and side[0] is not None:
                offset = (seq + syn - side[0] - 1) % (2 ** 32)
                side[1].append((offset, data))
    return flows


def reassemble(parts):
    data = bytearray()
    for start, chunk in sorted(parts):
        if start > len(data):
            break  # The incomplete suffix may never serve as evidence.
        overlap = min(len(chunk), len(data) - start)
        if data[start:start + overlap] != chunk[:overlap]:
            raise ValueError('Conflicting TCP retransmission')
        data.extend(chunk[overlap:])
    return bytes(data)


def socks_endpoint(data, start):
    if len(data) <= start:
        raise ValueError('Missing SOCKS address')
    kind = data[start]
    offset = start + 1
    if kind == 3:
        size = data[offset]
        offset += 1
        address = data[offset:offset + size].decode('ascii')
    elif kind in (1, 4):
        size = {1: 4, 4: 16}[kind]
        address = str(ipaddress.ip_address(data[offset:offset + size]))
    else:
        raise ValueError('Invalid SOCKS address')
    end = offset + size
    port, = struct.unpack_from('>H', data, end)
    return address, port, end + 2


def messages(data):
    while len(data) >= 24:
        magic, command, size, checksum = struct.unpack_from('<4s12sI4s', data)
        if magic != bytes.fromhex('0a03cf40') or len(data) < 24 + size:
            return
        body = data[24:24 + size]
        if double_sha(body)[:4] != checksum:
            raise ValueError('Invalid Signet message checksum')
        yield command.rstrip(b'\x00'), body
        data = data[24 + size:]


def prove(capture, socks_port, block, transaction):
    digest = double_sha(block[:80])
    counts = defaultdict(int)
    routes = {'block': set(), 'transaction': set()}
    for sent_side, recv_side in segments(capture, socks_port):
        sent = reassemble(sent_side[1])
        received = reassemble(recv_side[1])
        if not sent.startswith(b'\x05\x01\x00\x05\x01\x00') or not received.startswith(b'\x05\x00\x05\x00\x00'):
            continue
        try:
            host, dest, start = socks_endpoint(sent, 6)
            _, _, reply = socks_endpoint(received, 5)
        except (IndexError, ValueError, struct.error):
            continue  # Failed or incomplete SOCKS attempts provide no delivery evidence.
        if dest != 38333:
            continue
        if not host.endswith('.onion') and not ipaddress.ip_address(host).is_global:
            continue
        out = list(messages(sent[start:]))
        inc = list(messages(received[reply:]))
        if not all((b'verack', b'') in direction for direction in [out, inc]):
            continue
        # Nido sends exactly one MSG_WITNESS_BLOCK in each wallet block request.
        request = b'\x01' + struct.pack('<I', 0x40000002) + digest
        if (b'getdata', request) in out and (b'block', block) in inc:
            routes['block'].add(host)
            counts['block_sessions'] += 1
        for index, (command, payload) in enumerate(out):
            if command == b'tx' and payload == transaction:
                if any(c == b'ping' and len(v) == 8 and (b'pong', v) in inc for c, v in out[index + 1:]):
                    routes['transaction'].add(host)
                    counts['acknowledged_tx_sessions'] += 1
                    break
    if not all(routes.values()):
        raise ValueError(f'Missing complete matching sessions: {dict(counts)}')
    kinds = {k: sorted({'onion' if host.endswith('.onion') else 'IP' for host in hosts})
             for k, hosts in routes.items()}
    return {'block_hash': digest[::-1].hex(), 'raw_block_bytes': len(block),
            'destination_types': kinds,
            'wtxid': double_sha(transaction)[::-1].hex(), 'transaction_bytes': len(transaction),
            'block_peers': len(routes['block']), 'transaction_peers': len(routes['transaction']),
            **counts}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    parser.add_argument('socks_port', type=int)
    parser.add_argument('raw_block', type=Path, help='binary block obtained independently')
    parser.add_argument('transaction_hex', type=Path)
    args = parser.parse_args()
    print(json.dumps(prove(args.capture, args.socks_port, args.raw_block.read_bytes(),
                           bytes.fromhex(args.transaction_hex.read_text())), indent=2))
