import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path
from main import *
import contextlib
import io

K=bytes.fromhex('0123456789ABCDEF')
A=bytes.fromhex('133457799BBCDFF1')
P=bytes.fromhex('0123456789ABCDEF')
IV=bytes.fromhex('1234567890ABCDEF')

def check(label, actual, expected):
    if actual!=expected: raise AssertionError(label)
    print(label, 'OK', actual.hex().upper() if isinstance(actual,bytes) else actual)

def cli(*args):
    return subprocess.run(['sh',str(Path(__file__).with_name('run.sh')),*map(str,args)],capture_output=True,text=True)

def run():
    print('Round / key / L / R')
    check('DES 1',block(P,round_keys(A),True),bytes.fromhex('85E813540F0AB405'))
    check('DES 2',block(b'Now is t',round_keys(K)),bytes.fromhex('3FA40E8A984D4815'))
    msg=b'Now is the time for all '
    check('CBC',cbc_encrypt(pad(msg),K,IV,True)[:24],bytes.fromhex('E5C7CDDE872BF27C43E934008C389C0F683788499A7C05F6'))
    check('MAC',mac(msg,K),bytes.fromhex('11B27D834A55577B'))
    check('Empty MAC',mac(b'',K),bytes.fromhex('086F9A1D74C94D4E'))
    # PPM is a real binary image (2 x 2 pixels).
    image=b'P6\n2 2\n255\n'+bytes([255,0,0,0,255,0,0,0,255,255,255,255])
    with tempfile.TemporaryDirectory() as tmp:
        src,enc,dec=[Path(tmp)/n for n in ('input','encrypted','decrypted')]
        for name,data in [('empty',b''),('1 byte',b'A'),('8 bytes',b'12345678'),('17 bytes',bytes(range(17))),('PPM image',image),('Cyrillic','Привіт, Україно!'.encode())]:
            src.write_bytes(data)
            assert cli('enc',K.hex(),src,enc).returncode==0
            assert cli('dec',K.hex(),enc,dec).returncode==0
            check(name+' SHA256',hashlib.sha256(dec.read_bytes()).hexdigest(),hashlib.sha256(data).hexdigest())
        tag=cli('mac',A.hex(),enc).stdout.strip()
        good=cli('verify',A.hex(),enc,tag)
        check('EtM verify',(good.stdout.strip(),good.returncode),('OK',0))
        assert cli('dec',K.hex(),enc,dec).returncode==0
        check('EtM decrypted',dec.read_bytes(),src.read_bytes())
        bad=cli('verify',K.hex(),enc,tag)
        check('Wrong key',(bad.stdout.strip(),bad.returncode),('FAIL',1))
        changed=bytearray(enc.read_bytes()); changed[8]^=1; enc.write_bytes(changed)
        bad=cli('verify',A.hex(),enc,tag)
        check('Changed byte',(bad.stdout.strip(),bad.returncode),('FAIL',1))
    for key in WEAK:
        try: parse_key(key)
        except ValueError: continue
        raise AssertionError(key)
    print('All 16 weak/semi-weak keys rejected')
    warning = io.StringIO()
    with contextlib.redirect_stderr(warning):
        altered = parse_key(bytes(b ^ 1 for b in A).hex())
    check('Parity warning', 'incorrect odd parity' in warning.getvalue(), True)
    check('Parity does not affect DES', block(P, round_keys(altered)), block(P, round_keys(A)))
    samples = [encrypt(b'IV test', A) for _ in range(16)]
    check('Distinct random IVs (16 samples)', len({x[:8] for x in samples}), 16)
    check('Aligned padding', pad(b'12345678')[-8:], bytes([8])*8)
    for invalid in (b'', b'1234567', b'1234567\x00', b'123456\x01\x02'):
        try: unpad(invalid)
        except ValueError: continue
        raise AssertionError('Invalid padding accepted')
    print('Invalid padding rejected')
    for key in WEAK:
        with contextlib.redirect_stderr(io.StringIO()):
            try: parse_key(bytes(b ^ 1 for b in bytes.fromhex(key)).hex())
            except ValueError: continue
        raise AssertionError('Weak key with altered parity accepted')
    print('Weak keys with altered parity rejected')
    # Exercise hidden input in a real pseudo-terminal (Linux/WSL).
    import pty, select, time
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp)/'message'; src.write_bytes(msg)
        pid, fd = pty.fork()
        if pid == 0:
            os.execvp('sh', ['sh', str(Path(__file__).resolve().with_name('run.sh')), 'mac', '-', str(src)])
        output = b''; sent = False; deadline = time.monotonic()+10
        try:
            while time.monotonic() < deadline:
                if not select.select([fd], [], [], 0.2)[0]: continue
                try: chunk = os.read(fd, 4096)
                except OSError: break
                if not chunk: break
                output += chunk
                if b'Key:' in output and not sent:
                    os.write(fd, K.hex().encode()+b'\n'); sent = True
            else:
                os.kill(pid, 9)
                raise AssertionError('Hidden input timeout')
        finally:
            os.close(fd)
            _, status = os.waitpid(pid, 0)
        check('Hidden input exit', os.waitstatus_to_exitcode(status), 0)
        check('Hidden input MAC', b'11B27D834A55577B' in output, True)
        check('Key not echoed', K.hex().encode() not in output.lower(), True)
    print('ALL TESTS PASSED')

if __name__=='__main__': run()
