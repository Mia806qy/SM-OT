"""在一台电脑上启动两个独立进程，经 TCP + TLS 验证传输。"""
import concurrent.futures
import http.client
import os
from pathlib import Path
import re
import struct
import subprocess
import time

ROOT = Path(__file__).resolve().parent
EXE = ROOT / ('ot.exe' if os.name == 'nt' else 'ot')
IP = os.environ.get('OT_TEST_IP', '127.0.0.1')


def request(port, action, body=b''):
    c = http.client.HTTPConnection('127.0.0.1', port, timeout=12)
    try:
        c.request('POST', '/' + action, body, {'X-OT': '1'})
        r = c.getresponse()
        result = r.read()
        assert r.status == 200, (action, r.status, result[:100])
        return result
    finally:
        c.close()


def transfer(files, choices):
    data = bytes([len(files), len(choices)])
    for i, value in enumerate(files):
        name = f'资料{i}.txt'.encode()
        data += bytes([len(name)]) + name + struct.pack('>I', len(value)) + value
    with concurrent.futures.ThreadPoolExecutor() as pool:
        job = pool.submit(request, 8711, 'offer', data)
        for _ in range(100):
            catalog = request(8712, 'catalog')
            if catalog:
                break
            time.sleep(.02)
        assert catalog.decode().splitlines() == [str(len(choices))] + [
            f'{len(value)}\t资料{i}.txt' for i, value in enumerate(files)]
        assert request(8712, 'take', bytes(choices)) == b''.join(files[i] for i in choices)
        assert job.result()
        print('PASS', len(files), '选', len(choices), sum(map(len, files)), 'bytes')


def test(wrong):
    with subprocess.Popen([EXE, 'send', IP], cwd=ROOT, stdout=subprocess.PIPE) as a:
        try:
            a.stdout.readline()
            code = re.search(rb'[0-9a-f]{32}', a.stdout.readline())
            assert code, '无法开始配对，请确认本机端口空闲'
            with subprocess.Popen([EXE, 'receive', IP], cwd=ROOT, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE) as b:
                try:
                    b.stdin.write((b'0'*32 if wrong else code[0]) + b'\n')
                    b.stdin.flush()
                    if wrong:
                        assert b.wait(12) != 0 and a.wait(12) != 0
                        print('PASS 拒绝错误配对码')
                        return
                    assert b'8712' in b.stdout.readline()
                    a.stdout.readline()
                    assert b'8711' in a.stdout.readline()
                    assert request(8711, 'mode') == request(8712, 'mode') == b'lan'
                    assert request(8712, 'catalog') == b''
                    transfer([b'A', b'B'], [1])
                    transfer([b'abc', b'', os.urandom(1048577), b'xyz'], [2, 0])
                    transfer([bytes([i]) for i in range(32)], [31, 1, 3])
                finally:
                    if b.poll() is None:
                        b.terminate()
        finally:
            if a.poll() is None:
                a.terminate()


if __name__ == '__main__':
    test(True)
    test(False)
