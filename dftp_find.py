#!/usr/bin/env python3 -u
"""Locate .cod / crypto files on the device via DFTP without a database walk."""

import datetime
import os
import sys

import usb.core

import bb9900_rootkit as rk

HERE = os.path.dirname(os.path.abspath(__file__))
rk.LOG = open(os.path.join(HERE, 'dftp_find.log'), 'w')

PATHS = [
    '/system/',
    '/system/appdata/',
    '/system/appdata/rim/',
    '/store/',
    '/store/system/',
    '/store/appdata/',
    '/SDCard/',
]


def main():
    rk.log('=== DFTP file finder — %s ===' % datetime.datetime.now().isoformat())
    bb = rk.BB9900()
    try:
        if not bb.connect() or not bb.open_modes() or bb.dftp_ch is None:
            rk.log('Setup failed')
            return 1
        rk.log('DFTP ch=%d' % bb.dftp_ch)

        for path in PATHS:
            try:
                resp = bb.dftp_cmd('LIST %s DFTP/1.3' % path)
            except usb.core.USBError as exc:
                rk.log('%s: USB error %s' % (path, exc))
                break
            text = resp.decode('ascii', errors='replace')
            lines = text.splitlines()
            hits = [ln for ln in lines
                    if '.cod' in ln.lower() or 'crypto' in ln.lower()]
            rk.log('\n%s: status=%s lines=%d hits=%d'
                   % (path, lines[0] if lines else '<empty>', len(lines), len(hits)))
            for line in lines[:80]:
                rk.log('  ' + line)
        return 0
    except Exception as exc:
        rk.log('%s: %s' % (type(exc).__name__, exc))
        return 1
    finally:
        bb.disconnect()
        rk.LOG.close()


if __name__ == '__main__':
    sys.exit(main())
