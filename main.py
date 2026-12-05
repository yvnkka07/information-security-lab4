import argparse
import getpass
import hmac
import os
import re
import sys
from pathlib import Path
from des import block, round_keys

WEAK = '''0101010101010101 FEFEFEFEFEFEFEFE E0E0E0E0F1F1F1F1 1F1F1F1F0E0E0E0E
01FE01FE01FE01FE FE01FE01FE01FE01 1FE01FE00EF10EF1 E01FE01FF10EF10E
01E001E001F101F1 E001E001F101F101 1FFE1FFE0EFE0EFE FE1FFE1FFE0EFE0E
011F011F010E010E 1F011F010E010E01 E0FEE0FEF1FEF1FE FEE0FEE0FEF1FEF1'''.split()

def effective(key):
    return bytes(b & 254 for b in key)

def parse_key(text):
    if not re.fullmatch(r'[0-9a-fA-F]{16}',text):
        raise ValueError('Key must contain 16 hex digits')
    key = bytes.fromhex(text)
    if any(b.bit_count()%2 != 1 for b in key):
        print('Warning: incorrect odd parity',file=sys.stderr)
    if effective(key) in {effective(bytes.fromhex(k)) for k in WEAK}:
        raise ValueError('Weak or semi-weak DES key')
    return key

def xor(a,b):
    return bytes(x^y for x,y in zip(a,b))

def pad(data):
    n = 8-len(data)%8
    return data+bytes([n])*n

def unpad(data):
    if not data or len(data)%8 or not 1<=data[-1]<=8 or data[-data[-1]:]!=bytes([data[-1]])*data[-1]:
        raise ValueError('Invalid PKCS#7 padding')
    return data[:-data[-1]]

def cbc_encrypt(data,key,iv,trace=False):
    if len(iv)!=8 or len(data)%8: raise ValueError("Invalid CBC input")
    keys=round_keys(key)
    result=[]
    previous=iv
    for i in range(0,len(data),8):
        mixed=xor(data[i:i+8],previous)
        previous=block(mixed,keys)
        if trace: print(f'{i//8+1}: {data[i:i+8].hex().upper()} {mixed.hex().upper()} {previous.hex().upper()}')
        result.append(previous)
    return b''.join(result)

def cbc_decrypt(data,key,iv):
    if len(iv)!=8 or len(data)%8: raise ValueError("Invalid CBC input")
    keys=round_keys(key)[::-1]
    result=[]
    previous=iv
    for i in range(0,len(data),8):
        current=data[i:i+8]
        result.append(xor(block(current,keys),previous))
        previous=current
    return b''.join(result)

def encrypt(data,key):
    iv=os.urandom(8)
    return iv+cbc_encrypt(pad(data),key,iv)

def decrypt(data,key):
    if len(data)<16 or len(data)%8: raise ValueError('Invalid encrypted file length')
    return unpad(cbc_decrypt(data[8:],key,data[:8]))

def mac(data,key):
    return cbc_encrypt(pad(data),key,bytes(8))[-8:]

def interactive():
    modes = {'1': 'enc', '2': 'dec', '3': 'mac', '4': 'verify'}
    while True:
        print('\nDES SECURITY SYSTEM\n1. Encrypt file\n2. Decrypt file\n3. Generate MAC\n4. Verify MAC\n0. Exit')
        try:
            choice = input('Select mode: ').strip()
            if choice == '0':
                return 0
            if choice not in modes:
                print('Invalid selection')
                continue
            mode = modes[choice]
            key = parse_key(getpass.getpass('Key (16 hex digits): '))
            source = input('Input file: ').strip()
            target = None
            if mode in ('enc', 'dec'):
                target = input('Output file: ').strip()
            elif mode == 'verify':
                target = input('MAC (16 hex digits): ').strip()
            result = execute(mode, key, source, target)
            if result == 0 and mode in ('enc', 'dec'):
                print('Operation completed successfully.')
        except (ValueError, OSError) as exc:
            print(f'Error: {exc}', file=sys.stderr)
        except (EOFError, KeyboardInterrupt):
            print()
            return 0


def execute(mode, key, source, target=None):
    if mode == 'trace':
        if not re.fullmatch(r'[0-9a-fA-F]{16}', source):
            raise ValueError('Expected 16 hex digits')
        print(' i K            L        R')
        print(block(bytes.fromhex(source), round_keys(key), True).hex().upper())
        return 0
    data = Path(source).read_bytes()
    if mode == 'mac':
        print(mac(data, key).hex().upper())
    elif mode == 'verify':
        if not re.fullmatch(r'[0-9a-fA-F]{16}', target or ''):
            raise ValueError('Invalid tag')
        ok = hmac.compare_digest(mac(data, key), bytes.fromhex(target))
        print('OK' if ok else 'FAIL')
        return 0 if ok else 1
    else:
        if not target:
            raise ValueError('Output path required')
        Path(target).write_bytes(encrypt(data, key) if mode == 'enc' else decrypt(data, key))
    return 0


def main():
    if len(sys.argv) == 1:
        return interactive()
    parser=argparse.ArgumentParser(description='Educational DES/CBC/CBC-MAC')
    parser.add_argument('mode',choices=['enc','dec','mac','verify','trace'])
    parser.add_argument('key',help='16 hex digits or - for hidden input')
    parser.add_argument('source')
    parser.add_argument('target',nargs='?')
    args=parser.parse_args()
    try:
        key=parse_key(getpass.getpass('Key: ') if args.key=='-' else args.key)
        return execute(args.mode, key, args.source, args.target)
    except (ValueError,OSError) as exc:
        print(f'Error: {exc}',file=sys.stderr)
        return 2

if __name__=='__main__':
    sys.exit(main())
