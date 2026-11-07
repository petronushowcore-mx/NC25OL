"""Administrative entry point for the independent state witness.

Run under the witness service account, outside ledger storage authority. Private
keys are raw 32-byte Ed25519 seeds in files readable only by that account. This
reference listener binds loopback; terminate HTTPS at a separately managed proxy.
"""
import argparse
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'sdk/python'))
from nc25_universal_ledger import Ed25519DetachedSigner
from nc25_state_witness import WitnessStore, witness_server


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--database',type=Path,required=True)
    parser.add_argument('--key-file',type=Path,required=True)
    parser.add_argument('--key-id',required=True)
    sub=parser.add_subparsers(dest='action',required=True)
    sub.add_parser('init')
    enrol=sub.add_parser('enrol')
    enrol.add_argument('--connector',required=True)
    enrol.add_argument('--client-key-id',required=True)
    enrol.add_argument('--client-public',type=Path,required=True)
    serve=sub.add_parser('serve')
    serve.add_argument('--port',type=int,default=8081)
    args=parser.parse_args()
    signer=Ed25519DetachedSigner.from_private_bytes(args.key_id,args.key_file.read_bytes())
    if args.action=='init':
        with args.database.open('xb'):
            pass
    elif not args.database.is_file():
        parser.error('database missing; runtime never creates or resets an identity registry')
    store=WitnessStore(args.database,signer)
    if args.action=='enrol':
        store.enrol(args.connector,args.client_key_id,args.client_public.read_bytes())
        print('ENROLLED')
    elif args.action=='init':
        print(json.dumps({'key_id':signer.key_id,'public_key_hex':signer.public_key_bytes().hex()}))
    else:
        server=witness_server(('127.0.0.1',args.port),store)
        try:
            print('LISTENING '+str(server.server_port),flush=True)
            server.serve_forever()
        finally:
            server.server_close()

if __name__=='__main__':
    main()