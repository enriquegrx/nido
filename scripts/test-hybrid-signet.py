#!/usr/bin/env python3
"""Check the automatic hybrid route on public Signet in a dedicated Linux container.

Usage: python3 scripts/test-hybrid-signet.py /path/to/nido /path/to/new-output
Requires tcpdump with loopback capture permission and access to public Tor,
Signet and mempool.space. Reannounces one transaction already in Signet's mempool.
"""
import argparse
import base64
from contextlib import ExitStack
import hashlib
import json
import os
import pwd as accounts
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request


HEIGHT = 332450
BLOCK = '00000003f93de1834c7dad619c12f61367037dbb46e707ec296a3e2f65d65578'
PREV = '0000000c2f42d80585d9297745f96a3718fbcb0475ad3844b971f906d495ae03'
FUNDING = '9c84435f886693c6ce216e63ca99be22d7b3e111532e5c3d2abd303ca27c6921'
XPUB = 'tpubDCxX2sYFS5bDkSe5GKKYHjBW7tgyN1R3UchpLJvdbf54ohxeGRtd8MbDUe1cguVHe4vnK68DsuD5MXjxi9EXx16rb9EnNsaF5KT99CinaJz'
VERIFIER = Path(__file__).with_name('check-hybrid-signet-capture.py').resolve()


def public(path):
    with urllib.request.urlopen('https://mempool.space/signet/api' + path, timeout=20) as res:
        return res.read()


def wait(label, test, proc, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f'Service exited while waiting for {label}')
        try:
            result = test()
        except (ConnectionError, TimeoutError, urllib.error.URLError):
            result = None
        if result:
            return result
        time.sleep(1)
    raise RuntimeError(f'Timed out waiting for {label}')


def listeners(pid):
    inodes = set()
    for fd in Path(f'/proc/{pid}/fd').iterdir():
        try:
            inodes.add(os.readlink(fd))
        except FileNotFoundError:
            continue
    result = set()
    for line in Path(f'/proc/{pid}/net/tcp').read_text().splitlines()[1:]:
        _, local, _, state, *fields = line.split()
        if state == '0A' and local.startswith('0100007F:') and f'socket:[{fields[5]}]' in inodes:
            result.add(int(local.split(':')[1], 16))
    return result


def stop(proc, sig):
    if proc.poll() is None:
        proc.send_signal(sig)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def run(binary, output):
    block_file = output / 'block.raw'
    block = public('/block/' + BLOCK + '/raw')
    if hashlib.sha256(hashlib.sha256(block[:80]).digest()).digest()[::-1].hex() != BLOCK:
        raise ValueError('Unexpected reference block')
    block_file.write_bytes(block)
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            port = s.getsockname()[1]
        pwd = secrets.token_hex(24)
        env = {key: value for key, value in os.environ.items() if not key.startswith('NIDO_')}
        env.update(HOME=tmp, XDG_DATA_HOME=tmp, XDG_CONFIG_HOME=tmp, XDG_CACHE_HOME=tmp, NIDO_RPC_PASSWORD=pwd)
        auth = 'Basic ' + base64.b64encode(('test:' + pwd).encode()).decode()

        def rpc(method, params=(), wallet='', timeout=20):
            url = f'http://127.0.0.1:{port}/' + ('wallet/' + wallet if wallet else '')
            body = json.dumps({'method': method, 'params': params, 'id': 1}).encode()
            headers = {'Authorization': auth, 'Content-Type': 'application/json'}
            with urllib.request.urlopen(urllib.request.Request(url, body, headers), timeout=timeout) as response:
                obj = json.load(response)
            if obj.get('error'):
                raise RuntimeError(f"{method}: {obj['error']}")
            return obj['result']

        log = stack.enter_context((output / 'nido.log').open('w'))
        proc = subprocess.Popen([binary, '--network', 'signet', '--tor', '--no-browser',
                                 '--data-dir', str(Path(tmp) / 'data'), '--rpc-user', 'test',
                                 '--listen-port', str(port), '--birthday-height', str(HEIGHT - 1),
                                 '--birthday-hash', PREV], env=env, stdout=log, stderr=subprocess.STDOUT)
        stack.callback(stop, proc, signal.SIGTERM)
        info = wait('local RPC', lambda: rpc('getappinfo'), proc, 45)
        if info.get('node') is not None or info['tor']['level'] != 'all':
            raise RuntimeError('Expected hybrid Tor with automatic peers')
        socks, = wait('embedded SOCKS', lambda: listeners(proc.pid) - {port}, proc, 30)
        capture = output / 'socks.pcap'
        cap_log = output / 'tcpdump.log'
        cap_file = stack.enter_context(cap_log.open('w'))
        cap = subprocess.Popen(['tcpdump', '-i', 'lo', '-p', '-n', '-Z', accounts.getpwuid(os.getuid()).pw_name,
                                '-U', '-s', '0', '-w', str(capture), 'tcp', 'and', 'host', '127.0.0.1',
                                'and', 'port', str(socks)], stderr=cap_file, env={**os.environ, 'LC_ALL': 'C'})
        stack.callback(stop, cap, signal.SIGINT)
        wait('capture on fixture loopback', lambda: 'listening on' in cap_log.read_text(), cap, 10)
        wait('Tor bootstrap', lambda: rpc('getappinfo')['tor']['state'] == 'ready', proc, 240)
        rpc('createwallet', ['watch'])
        descs = [dict(desc=f'wpkh({XPUB}/{k}/*)', active=True, internal=bool(k), range=[0, 9], timestamp=0)
                 for k in (0, 1)]
        imported = rpc('importdescriptors', [descs], 'watch', 90)
        if not all(r['success'] for r in imported):
            raise RuntimeError('Failed to import public watch-only descriptors')
        wait('wallet block', lambda: any(s['blocks_with_txs'] for s in rpc('getscanstatus')), proc, 300)
        if rpc('gettransaction', [FUNDING], 'watch')['blockhash'] != BLOCK:
            raise RuntimeError('Funding transaction belongs to another block')
        # The independent node must already report the transaction as unconfirmed.
        for entry in json.loads(public('/mempool/recent')):
            txid = entry['txid']
            raw = public(f'/tx/{txid}/hex').decode().strip()
            if json.loads(public(f'/tx/{txid}/status'))['confirmed'] is False:
                break
        else:
            raise RuntimeError('No unconfirmed Signet transaction available')
        tx_file = output / 'transaction.hex'
        tx_file.write_text(raw + '\n')
        if rpc('sendrawtransaction', [raw], timeout=240) != txid:
            raise RuntimeError('Wrong transaction returned by Nido')
        after = json.loads(public(f'/tx/{txid}/status'))
        stop(cap, signal.SIGINT)
        if cap.returncode != 0:
            raise RuntimeError('Capture failed')
        receipt = subprocess.check_output([sys.executable, VERIFIER, capture, str(socks), block_file, tx_file], text=True)
        result = dict(json.loads(receipt), height=HEIGHT, txid=txid, status_after=after, socks_port=socks,
                      service_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                      capture_sha256=hashlib.sha256(capture.read_bytes()).hexdigest())
        (output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps(result, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('service', type=Path)
    parser.add_argument('new_output_directory', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    out = args.new_output_directory.resolve()
    out.mkdir(mode=0o700)
    run(args.service.resolve(strict=True), out)
