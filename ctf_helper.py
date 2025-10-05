#!/usr/bin/env python3
"""
CTF Helper - petit outil CLI pour encodages/décodages & hashing
Usage examples:
  python3 ctf_helper.py encode --type base64 --text "hello"
  python3 ctf_helper.py decode --type hex --text "68656c6c6f"
  python3 ctf_helper.py hash --type sha256 --text "password"
  python3 ctf_helper.py xor --key "key" --text "secret"
"""

import argparse
import base64
import binascii
import hashlib
import sys
import urllib.parse
from codecs import decode as codecs_decode, encode as codecs_encode

def b64_encode(s: str) -> str:
    return base64.b64encode(s.encode()).decode()

def b64_decode(s: str) -> str:
    return base64.b64decode(s).decode(errors='ignore')

def hex_encode(s: str) -> str:
    return binascii.hexlify(s.encode()).decode()

def hex_decode(s: str) -> str:
    return binascii.unhexlify(s).decode(errors='ignore')

def rot13_encode(s: str) -> str:
    return codecs_encode(s, 'rot_13')

def rot13_decode(s: str) -> str:
    return codecs_decode(s, 'rot_13')

def url_encode(s: str) -> str:
    return urllib.parse.quote(s)

def url_decode(s: str) -> str:
    return urllib.parse.unquote(s)

def md_hash(s: str, algo: str) -> str:
    h = hashlib.new(algo)
    h.update(s.encode())
    return h.hexdigest()

def xor_bytes(data: bytes, key: bytes) -> bytes:
    return bytes([b ^ key[i % len(key)] for i, b in enumerate(data)])

def xor_encode_hex(s: str, key: str) -> str:
    res = xor_bytes(s.encode(), key.encode())
    return res.hex()

def xor_decode_hex(hex_s: str, key: str) -> str:
    try:
        raw = bytes.fromhex(hex_s)
    except ValueError:
        return "<invalid hex input>"
    res = xor_bytes(raw, key.encode())
    return res.decode(errors='ignore')

def build_parser():
    p = argparse.ArgumentParser(prog='ctf_helper', description='Outils simples pour CTF (encode/decode/hash/xor)')
    sub = p.add_subparsers(dest='cmd', required=True)

    # encode
    pe = sub.add_parser('encode', help='Encodage (base64, hex, rot13, url)')
    pe.add_argument('--type', required=True, choices=['base64','hex','rot13','url'], help='Type d\'encodage')
    pe.add_argument('--text', required=True, help='Texte à encoder')

    # decode
    pd = sub.add_parser('decode', help='Décodage (base64, hex, rot13, url)')
    pd.add_argument('--type', required=True, choices=['base64','hex','rot13','url'], help='Type de décodage')
    pd.add_argument('--text', required=True, help='Texte à décoder')

    # hash
    ph = sub.add_parser('hash', help='Hash (md5, sha1, sha256)')
    ph.add_argument('--type', required=True, choices=['md5','sha1','sha256'], help='Algorithme de hash')
    ph.add_argument('--text', required=True, help='Texte à hasher')

    # xor
    px = sub.add_parser('xor', help='XOR simple (sortie hex). Pour décoder, donne la hex pour --text')
    px.add_argument('--key', required=True, help='Clef (string)')
    px.add_argument('--text', required=True, help='Texte à encoder (ou hex à décoder)')
    px.add_argument('--mode', choices=['encode','decode'], default='encode', help='encode (texte -> hex) ou decode (hex -> texte)')

    return p

def main():
    parser = build_parser()
    args = parser.parse_args()

    try:
        if args.cmd == 'encode':
            t = args.type
            if t == 'base64':
                print(b64_encode(args.text))
            elif t == 'hex':
                print(hex_encode(args.text))
            elif t == 'rot13':
                print(rot13_encode(args.text))
            elif t == 'url':
                print(url_encode(args.text))

        elif args.cmd == 'decode':
            t = args.type
            if t == 'base64':
                print(b64_decode(args.text))
            elif t == 'hex':
                print(hex_decode(args.text))
            elif t == 'rot13':
                print(rot13_decode(args.text))
            elif t == 'url':
                print(url_decode(args.text))

        elif args.cmd == 'hash':
            a = {'md5':'md5','sha1':'sha1','sha256':'sha256'}[args.type]
            print(md_hash(args.text, a))

        elif args.cmd == 'xor':
            if args.mode == 'encode':
                print(xor_encode_hex(args.text, args.key))
            else:
                print(xor_decode_hex(args.text, args.key))

    except Exception as e:
        print(f"Erreur : {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == '__main__':
    main()
